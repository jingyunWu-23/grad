FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && curl --fail --show-error --silent --location https://apt.llvm.org/llvm-snapshot.gpg.key \
       --output /usr/share/keyrings/llvm-archive-keyring.asc \
    && printf '%s\n' 'deb [signed-by=/usr/share/keyrings/llvm-archive-keyring.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-23 main' \
       > /etc/apt/sources.list.d/llvm-23.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential clang-23 llvm-23 llvm-23-dev lld-23 libz3-dev \
       python3 python3-venv bc bison flex libelf-dev libssl-dev libcap-dev \
       pkg-config cpio rsync xz-utils zstd dwarves kmod git \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/percpu-venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/percpu-checker
COPY percpu-checker/requirements.txt .
RUN python3 -m venv /opt/percpu-venv \
    && python -m pip install --no-cache-dir -r requirements.txt

COPY percpu-checker/.clang-format .
COPY percpu-checker/include/ include/
COPY percpu-checker/tools/ tools/
COPY percpu-checker/scripts/ scripts/
COPY percpu-checker/schemas/ schemas/
COPY percpu-checker/configs/ configs/
COPY docker/percpu-detector.sh bin/percpu-detector
RUN mkdir build \
    && clang++-23 -Iinclude tools/percpu-check/main.cpp \
       $(llvm-config-23 --cxxflags --ldflags --system-libs --libs core irreader support) \
       -std=c++17 -o build/percpu-check \
    && clang++-23 -std=c++17 tools/percpu-smt/main.cpp -lz3 -o build/percpu-smt \
    && ./bin/percpu-detector --help

WORKDIR /workspace
ENTRYPOINT ["/opt/percpu-checker/bin/percpu-detector"]
CMD ["--help"]
