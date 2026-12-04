# Valkey with the oidc module built in, at
# /usr/lib/valkey/modules/libvalkey_oidc.so.
#
#   docker build -t ghcr.io/bmurray/valkey-oidc:<version> .
#   docker build --target dist --output dist .   # just the .so and the mint test tool
#
# The module is built on Debian 12 (glibc 2.36), so it also loads in
# bookworm-based Valkey images, and only after formatting, clippy and the
# unit tests pass.

FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS toolchain
# bindgen (used by the valkey-module crate) needs libclang.
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang libclang-dev \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_BUILD_JOBS=2
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup toolchain install

FROM toolchain AS build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY hack/mint.rs hack/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo fmt --check \
 && cargo clippy --locked --all-targets --features mint -- -D warnings \
 && cargo test --locked --features mint \
 && cargo build --locked --release --lib \
 && cargo build --locked --release --features mint --example mint \
 && mkdir -p /out \
 && cp target/release/libvalkey_oidc.so target/release/examples/mint /out/

FROM scratch AS dist
COPY --from=build /out/ /

FROM valkey/valkey:8.1@sha256:5032c4dd7abe08d6fd9382054608183e2bf1f7e3895ef619b8784698454325f7
LABEL org.opencontainers.image.source="https://github.com/bmurray/valkey-oidc" \
      org.opencontainers.image.description="Valkey 8.1 with the valkey-oidc module (OIDC / Kubernetes ServiceAccount token AUTH)" \
      org.opencontainers.image.licenses="BSD-3-Clause"
COPY --from=build /out/libvalkey_oidc.so /usr/lib/valkey/modules/libvalkey_oidc.so
