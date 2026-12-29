# Per-CPU Checker

面向 Linux 7.2.6 x86-64 SMP 配置的静态分析工具。扫描器读取 LLVM IR，Python 流水线建立资源与访问索引，分析 RQ1 CPU 连续性、RQ2 对象生命周期、RQ3 跨上下文访问一致性。有限验证使用 Z3，证据不足的候选保留为 `Unknown`。

## 依赖

| 用途 | 依赖 |
| --- | --- |
| 扫描器与 LLVM IR 重放 | Clang/LLVM 23，含 `clang-23`、`clang++-23`、`llvm-config-23`、LLVM 开发头文件和库 |
| 有限约束求解 | Z3 C++ 开发包，含 `z3++.h` 和 `libz3` |
| 分析脚本 | Python 3.11 或更新版本、`venv`、`pip`、`jsonschema>=4,<5` |
| 构建内核及生成编译数据库 | GNU Make、Clang/LLVM 23、LLD 23、宿主 C 工具链、Flex、Bison、bc、OpenSSL 和 ELF 开发包 |
| CMake 构建方式 | CMake 3.20 或更新版本 |

Debian/Ubuntu 环境可按以下包名准备依赖。LLVM 23 版本包需由所使用的镜像或 Apt 软件源提供。

```sh
sudo apt-get install build-essential clang-23 llvm-23 llvm-23-dev lld-23 \
  libz3-dev cmake python3 python3-venv python3-pip \
  bc flex bison libssl-dev libelf-dev cpio rsync xz-utils zstd dwarves
```

容器以 root 运行时直接执行 `apt-get`。Python 依赖以 [requirements.txt](percpu-checker/requirements.txt) 为准。

## Docker 部署

镜像提供 Clang/LLVM 23、Z3、Python 和 Kbuild 所需工具。内核源码随仓库一起下载，运行时从宿主机挂载，因此生成的编译数据库、IR、索引和报告会留在宿主机。以下命令面向 Linux 的 Docker 环境，使用 x86-64 镜像。

```sh
git clone --depth 1 https://github.com/jingyunWu-23/grad.git
cd grad
docker build --platform linux/amd64 -t percpu-checker:llvm23 .
```

在当前终端定义一个运行函数。它把仓库映射到 `/workspace`，用当前用户的 UID/GID 写出文件，默认使用两个编译任务。

```sh
detector() {
  docker run --rm --platform linux/amd64 --network none \
    --user "$(id -u):$(id -g)" -e JOBS="${JOBS:-2}" \
    --mount "type=bind,source=$PWD,target=/workspace" \
    percpu-checker:llvm23 "$@"
}
```

首次运行时准备内核构建目录和编译数据库，再以 5 个 C 编译单元验证流程。

```sh
detector prepare
detector scan /workspace/results/smoke-scan 5
detector analyze /workspace/results/smoke-scan /workspace/results/smoke-analysis
```

全量扫描省略数量限制。每次使用新的输出目录。

```sh
detector scan /workspace/results/full-scan
detector analyze /workspace/results/full-scan /workspace/results/full-analysis
```

扫描记录在 `results/full-scan/manifest.jsonl`，分析报告在 `results/full-analysis/report.md`。可以在内存充足时调高 `JOBS`。镜像构建需要联网安装依赖，检测阶段离线运行。已生成容器编译数据库时，可以直接从 `scan` 开始。`prepare` 复用已有 `build-docker-7.2.6/.config`，新构建目录则从仓库保存的目标配置初始化。

## 构建检测工具

以下命令在仓库内的 `percpu-checker/` 目录执行。

```sh
cd percpu-checker
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
cmake -S . -B build -DLLVM_DIR="$(llvm-config-23 --cmakedir)" \
  -DCMAKE_C_COMPILER=clang-23 -DCMAKE_CXX_COMPILER=clang++-23
cmake --build build -j 2
```

也可以直接构建两个二进制。

```sh
mkdir -p build
clang++-23 -Iinclude tools/percpu-check/main.cpp \
  $(llvm-config-23 --cxxflags --ldflags --system-libs --libs core irreader support) \
  -std=c++17 -o build/percpu-check
clang++-23 -std=c++17 tools/percpu-smt/main.cpp -lz3 -o build/percpu-smt
```

## 准备检测输入

目标 Linux 7.2.6 源码树位于仓库根目录的 `linux-7.2.6/`。当前目标配置在 [linux-7.2.6-x86_64.config](percpu-checker/configs/linux-7.2.6-x86_64.config)。使用已有的同源码、同配置 Kbuild 目录时，可直接使用它的生成头文件和编译数据库。干净环境可按以下步骤生成。

```sh
kernel=../linux-7.2.6
kernel_build=../build-7.2.6-llvm23
mkdir -p "$kernel_build"
cp configs/linux-7.2.6-x86_64.config "$kernel_build/.config"
make -C "$kernel" O="$(realpath "$kernel_build")" LLVM=-23 olddefconfig
make -C "$kernel" O="$(realpath "$kernel_build")" LLVM=-23 -j 2 vmlinux modules
python "$kernel/scripts/clang-tools/gen_compile_commands.py" \
  -d "$kernel_build" -a llvm-ar-23 -o "$kernel_build/compile_commands.json"
```

编译数据库决定实际扫描的编译单元。跨目录移动已有构建输入时，可在原环境生成相对路径版本，再保持源码和构建目录的相对层级一同迁移。

```sh
python scripts/relocate_compile_db.py \
  --database "$kernel_build/compile_commands.json" \
  --old-source "$kernel" --source "$kernel" \
  --old-build "$kernel_build" --build "$kernel_build" \
  --output "$kernel_build/compile_commands.relative.json"
```

## 离线检测

从 `percpu-checker/` 执行。新任务请使用新的结果目录。

```sh
database="$kernel_build/compile_commands.json"
python scripts/run.py --database "$database" \
  --source "$kernel" --config "$kernel_build/.config" \
  --scanner build/percpu-check --resource-flow --context-sync --linear-traces \
  --jobs 2 --output results/scan

python scripts/analyze.py --manifest results/scan/manifest.jsonl \
  --source-root "$kernel" --revision linux-7.2.6 \
  --config "$kernel_build/.config" --solver build/percpu-smt \
  --output results/analysis
```

首次确认环境可在扫描命令中加 `--limit 5`，在单独目录做小批量检查。分析默认离线运行。汇编输入及其他覆盖边界由运行产物记录。Docker 使用具备上述依赖的镜像，把整个仓库挂载到任意容器目录，在容器内构建扫描器并运行相同命令。

仓库跟踪检测源码、模型配置示例、Schema、目标内核配置和 Linux 7.2.6 源码。生成的编译数据库、构建产物、检测结果和本地密钥作为本地输入或输出管理。
