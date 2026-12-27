# syntax=docker/dockerfile:1.7
# Container image for the tachyk CLI and control plane, published to ghcr.io/tachyk/tachyk.
#
# Usage:
#   docker build -t tachyk:local .
#   docker run --rm ghcr.io/tachyk/tachyk:<tag> --help

FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

# aws-lc-rs builds its C and assembly sources with cmake and clang.
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask

RUN cargo build --release --locked -p tachyk-cli --bin tachyk \
    && install -m 0755 target/release/tachyk /usr/local/bin/tachyk

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="tachyk" \
      org.opencontainers.image.description="RAM-first, Kubernetes-compatible container orchestrator" \
      org.opencontainers.image.source="https://github.com/tachyk/tachyk" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 65532 --home-dir /var/lib/tachyk --create-home tachyk \
    && mkdir -p /var/lib/tachyk/data && chown -R tachyk:tachyk /var/lib/tachyk

COPY --from=builder /usr/local/bin/tachyk /usr/local/bin/tachyk
COPY LICENSE NOTICE /usr/share/doc/tachyk/

USER tachyk
WORKDIR /var/lib/tachyk
VOLUME ["/var/lib/tachyk/data"]

ENTRYPOINT ["tachyk"]
CMD ["--help"]
