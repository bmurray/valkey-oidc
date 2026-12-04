# The valkey-oidc init-container image: it delivers the module to a stock
# Valkey image rather than baking it into a custom one. Mount an emptyDir at
# /opt/valkey-oidc; the default command copies in
#
#   /opt/valkey-oidc/libvalkey_oidc.so    loadmodule it by this absolute path
#
#   docker build -t ghcr.io/bmurray/valkey-oidc-module:<version> .
#   docker build --target dist --output dist .   # just the .so and the mint test tool
#
# There is deliberately no Valkey image with the module built in: run the
# official one, unmodified, and upgrade it independently of the module.
#
# The module is built on Debian 12 (glibc 2.36), so it loads in any official
# Debian-based Valkey image, and only after formatting, clippy and the unit
# tests pass. No CA bundle is needed, as Mozilla's roots are built in.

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

FROM busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
LABEL org.opencontainers.image.source="https://github.com/bmurray/valkey-oidc" \
      org.opencontainers.image.description="valkey-oidc init-container image: copies libvalkey_oidc.so into /opt/valkey-oidc" \
      org.opencontainers.image.licenses="BSD-3-Clause"
COPY --from=build /out/libvalkey_oidc.so /valkey-oidc/libvalkey_oidc.so
CMD ["cp", "/valkey-oidc/libvalkey_oidc.so", "/opt/valkey-oidc/"]
