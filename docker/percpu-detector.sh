#!/bin/sh
# 编译数据库、扫描数据和报告落在挂载的工作区。
set -eu

usage() {
    cat <<'USAGE'
Usage:
  percpu-detector prepare
  percpu-detector scan OUTPUT [C_COMMAND_LIMIT]
  percpu-detector analyze SCAN_DIRECTORY OUTPUT
  percpu-detector --help

Defaults: workspace /workspace, kernel linux-7.2.6, build build-docker-7.2.6.
Overrides: WORKSPACE, KERNEL_SOURCE, KERNEL_BUILD, COMPILE_DATABASE, JOBS.
USAGE
}

workspace=${WORKSPACE:-/workspace}
source=${KERNEL_SOURCE:-"$workspace/linux-7.2.6"}
build=${KERNEL_BUILD:-"$workspace/build-docker-7.2.6"}
database=${COMPILE_DATABASE:-"$build/compile_commands.json"}
jobs=${JOBS:-2}
checker=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

case "${1:---help}" in
    prepare)
        [ "$#" -eq 1 ] || { usage >&2; exit 2; }
        mkdir -p "$build"
        if [ ! -f "$build/.config" ]; then
            cp "$checker/configs/linux-7.2.6-x86_64.config" "$build/.config"
        fi
        make -C "$source" O="$build" ARCH=x86_64 LLVM=-23 olddefconfig
        make -C "$source" O="$build" ARCH=x86_64 LLVM=-23 -j "$jobs" vmlinux modules
        exec python "$source/scripts/clang-tools/gen_compile_commands.py" \
            -d "$build" -a llvm-ar-23 -o "$database"
        ;;
    scan)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || { usage >&2; exit 2; }
        output=$2
        if [ "$#" -eq 3 ]; then
            set -- --limit "$3"
        else
            set --
        fi
        exec python "$checker/scripts/run.py" --database "$database" \
            --source "$source" --config "$build/.config" --scanner "$checker/build/percpu-check" \
            --resource-flow --context-sync --linear-traces --jobs "$jobs" --output "$output" "$@"
        ;;
    analyze)
        [ "$#" -eq 3 ] || { usage >&2; exit 2; }
        exec python "$checker/scripts/analyze.py" --manifest "$2/manifest.jsonl" \
            --source-root "$source" --revision linux-7.2.6 --config "$build/.config" \
            --solver "$checker/build/percpu-smt" --output "$3"
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
