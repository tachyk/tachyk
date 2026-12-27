#!/bin/bash -eu
# Builds every cargo-fuzz target and copies the binaries to $OUT.

cd "$SRC/tachyk/fuzz"
cargo fuzz build -O --debug-assertions

for target in fuzz_targets/*.rs; do
  name="$(basename "$target" .rs)"
  cp "target/x86_64-unknown-linux-gnu/release/$name" "$OUT/"
done
