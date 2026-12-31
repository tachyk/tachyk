# syntax=docker/dockerfile:1.7
# Reproducible multi-stage builder for the tachyk OS Unified Kernel Image (UKI) appliance.
#
# Usage:
#   docker build -f appliance/Dockerfile --target artifacts --output type=local,dest=./appliance/out .

ARG RUST_VERSION=1.86
ARG TARGET_ARCH=x86_64
ARG SOURCE_DATE_EPOCH=1735689600
ARG TACHYK_OS_VERSION=0.3.0

# ------------------------------------------------------------------------------
# Stage 1: Build static musl tachyk binary
# ------------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-bookworm@sha256:300ec56abce8cc9448ddea2172747d048ed902a3090e6b57babb2bf19f754081 AS rust-builder

ARG TARGET_ARCH
ENV CARGO_TERM_COLOR=never

RUN apt-get update && apt-get install -y --no-install-recommends \
      musl-tools pkg-config cmake clang perl make \
    && rm -rf /var/lib/apt/lists/*

RUN case "${TARGET_ARCH}" in \
      x86_64)  rustup target add x86_64-unknown-linux-musl ;; \
      aarch64) rustup target add aarch64-unknown-linux-musl ;; \
      *)       echo "unsupported TARGET_ARCH: ${TARGET_ARCH}" >&2; exit 1 ;; \
    esac

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN case "${TARGET_ARCH}" in \
      x86_64)  MUSL_TARGET="x86_64-unknown-linux-musl" ;; \
      aarch64) MUSL_TARGET="aarch64-unknown-linux-musl" ;; \
    esac \
    && cargo build --release --locked --target "${MUSL_TARGET}" -p tachyk-cli --bin tachyk \
    && install -m 0755 "target/${MUSL_TARGET}/release/tachyk" /usr/local/bin/tachyk

# ------------------------------------------------------------------------------
# Stage 2: Build static PID 1 launcher (/init) with musl
# ------------------------------------------------------------------------------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS init-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc musl-tools \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY appliance/init.c ./init.c
RUN musl-gcc -static -O2 -Wall -Wextra -Werror -s init.c -o /usr/local/bin/tachyk-init

# ------------------------------------------------------------------------------
# Stage 3: UKI & composefs appliance builder image
# ------------------------------------------------------------------------------
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS uki-builder

ARG TARGET_ARCH
ARG SOURCE_DATE_EPOCH
ARG TACHYK_OS_VERSION

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV TACHYK_OS_VERSION=${TACHYK_OS_VERSION}
ENV TARGET_ARCH=${TARGET_ARCH}
ENV TZ=UTC
ENV LC_ALL=C

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      binutils \
      ca-certificates \
      composefs \
      cpio \
      crun \
      erofs-utils \
      gzip \
      jq \
      openssl \
      python3 \
      sbsigntool \
      systemd-boot-efi \
      systemd-ukify \
      zstd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /appliance
COPY --from=rust-builder /usr/local/bin/tachyk /opt/tachyk/bin/tachyk
COPY --from=init-builder /usr/local/bin/tachyk-init /opt/tachyk/bin/init
COPY appliance/kernel.config /appliance/kernel.config
COPY appliance/sysctl-hardening.conf /appliance/sysctl-hardening.conf
COPY appliance/init.c /appliance/init.c
COPY appliance/composefs-build.sh /appliance/composefs-build.sh
COPY appliance/mkuki.sh /appliance/mkuki.sh

RUN chmod 0755 /appliance/composefs-build.sh /appliance/mkuki.sh

# Build the immutable EROFS + composefs rootfs and initramfs inside the builder.
# When a hardened Linux 6.12+ kernel image is mounted at /input/vmlinuz at runtime,
# run mkuki.sh to emit /out/tachyk-os-<arch>.efi and /out/tachyk-os-<arch>.pcr-manifest.json.
RUN /appliance/composefs-build.sh \
      --tachyk-bin /opt/tachyk/bin/tachyk \
      --crun-bin /usr/bin/crun \
      --init-bin /opt/tachyk/bin/init \
      --ca-bundle /etc/ssl/certs/ca-certificates.crt \
      --sysctl-conf /appliance/sysctl-hardening.conf \
      --output-dir /opt/tachyk/rootfs \
      --arch "${TARGET_ARCH}" \
      --version "${TACHYK_OS_VERSION}"

ENTRYPOINT ["/appliance/mkuki.sh"]
CMD ["--help"]

# ------------------------------------------------------------------------------
# Stage 4: Export rootfs / composefs artifacts cleanly
# ------------------------------------------------------------------------------
FROM scratch AS artifacts
COPY --from=uki-builder /opt/tachyk/rootfs /

# Export-only stage; use non-root if this stage is run as a container.
USER 65532:65532
