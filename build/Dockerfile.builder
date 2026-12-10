# Toolchain for compiling eBPF C and building the Go loader.
FROM golang:1.27-trixie
# Packages named by the ebpf-go getting-started guide.
RUN apt-get update && apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev linux-headers-amd64 \
    && rm -rf /var/lib/apt/lists/*
# bpftool: used later to list loaded programs and read their run-time statistics.
RUN apt-get update && apt-get install -y --no-install-recommends bpftool \
    && rm -rf /var/lib/apt/lists/*
# The guide notes Debian may need this so that <asm/types.h> is found.
RUN ln -sf /usr/include/asm-generic/ /usr/include/asm
WORKDIR /src
