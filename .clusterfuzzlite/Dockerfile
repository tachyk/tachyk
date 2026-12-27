# ClusterFuzzLite builder for the tachyk cargo-fuzz targets in fuzz/.
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:17f59091d55149f9559d853fcb2135315310a9069f1f2ca40516f4bc8c05eeb0

# aws-lc-rs builds its C and assembly sources with cmake and clang.
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*

COPY . $SRC/tachyk
WORKDIR $SRC/tachyk
COPY .clusterfuzzlite/build.sh $SRC/
