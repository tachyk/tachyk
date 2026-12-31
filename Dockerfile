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

FROM rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS runtime-config

# Runtime user for the distroless image, which has no shell or user management tools.
RUN mkdir -p /runtime/etc /runtime/var/lib/tachyk/data \
    && printf "%s\n" \
      "root:x:0:0:root:/root:/sbin/nologin" \
      "nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin" \
      "tachyk:x:65532:65532::/var/lib/tachyk:/usr/sbin/nologin" > /runtime/etc/passwd \
    && printf "%s\n" \
      "root:x:0:" \
      "nobody:x:65534:" \
      "tty:x:5:" \
      "staff:x:50:" \
      "tachyk:x:65532:" > /runtime/etc/group \
    && chown -R 65532:65532 /runtime/var/lib/tachyk

# Distroless runtime without a shell or package manager.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="tachyk" \
      org.opencontainers.image.description="RAM-first, Kubernetes-compatible container orchestrator" \
      org.opencontainers.image.source="https://github.com/tachyk/tachyk" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=runtime-config /runtime/etc/passwd /etc/passwd
COPY --from=runtime-config /runtime/etc/group /etc/group
COPY --from=runtime-config --chown=65532:65532 /runtime/var/lib/tachyk /var/lib/tachyk

COPY --from=builder /usr/local/bin/tachyk /usr/local/bin/tachyk
COPY LICENSE NOTICE /usr/share/doc/tachyk/

USER tachyk
WORKDIR /var/lib/tachyk
VOLUME ["/var/lib/tachyk/data"]

ENTRYPOINT ["tachyk"]
CMD ["--help"]
