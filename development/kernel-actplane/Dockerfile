FROM actplane-authbench-builder:exec64-packed-v2 AS build
WORKDIR /module
# Only native build dependencies come from the toolchain image.
RUN ln -s /src/libbpf libbpf && ln -s /src/bpftool bpftool && ln -s /src/vmlinux vmlinux
COPY src/ ./
ENV ACTPLANE_REBUILD_BPF=1
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=actplane-module-release,target=/module/target \
    make -C bpf bpf-objects && \
    cargo test --locked --release -p actplane-ifc-compiler && \
    cargo build --locked --release -p actplane && \
    cp target/release/actplane /tmp/actplane-release

FROM scratch AS artifact
COPY --from=build /tmp/actplane-release /actplane
