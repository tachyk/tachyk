# ClusterFuzzLite builder for the tachyk cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:d1be371c4cfc63cb13da67c661c551f84817db1e0dca6508818edd180843de60

# parking_lot 0.13 requires Rust 1.95 or newer, while the pinned base builder
# ships nightly-2025-09-05 (Rust 1.91). Install a newer nightly and make the
# cargo wrapper and rustup use it.
ARG FUZZ_TOOLCHAIN=nightly-2026-12-25
RUN rustup toolchain install "${FUZZ_TOOLCHAIN}" --profile minimal --component rust-src \
    && rustup default "${FUZZ_TOOLCHAIN}"
ENV RUSTUP_TOOLCHAIN=${FUZZ_TOOLCHAIN}

# aws-lc-rs builds its C and assembly sources with cmake and clang.
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*

COPY . $SRC/tachyk
WORKDIR $SRC/tachyk
COPY .clusterfuzzlite/build.sh $SRC/
