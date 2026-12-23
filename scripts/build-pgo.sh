#!/usr/bin/env bash
# 2-stage LLVM Profile-Guided Optimization (PGO) + LTO release build for tachyk on Linux.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PGO_DIR="$ROOT_DIR/target/pgo-profiles"
rm -rf "$PGO_DIR" && mkdir -p "$PGO_DIR"

LLVM_PROFDATA="$(rustc --print target-libdir)/../bin/llvm-profdata"
if [ ! -x "$LLVM_PROFDATA" ]; then
  LLVM_PROFDATA="$(command -v llvm-profdata || true)"
fi
if [ -z "$LLVM_PROFDATA" ] || [ ! -x "$LLVM_PROFDATA" ]; then
  echo "error: llvm-profdata not found (install via: rustup component add llvm-tools-preview)" >&2
  exit 1
fi

echo "[1/3] Building instrumented release binary..."
RUSTFLAGS="-Cprofile-generate=$PGO_DIR"   cargo build --release -p tachyk-cli --manifest-path "$ROOT_DIR/Cargo.toml"

echo "[2/3] Collecting representative workload profiles..."
BENCH_DIR="$(mktemp -d)"
trap 'rm -rf "$BENCH_DIR"' EXIT
"$ROOT_DIR/target/release/tachyk" --data-dir "$BENCH_DIR/local" bench --threads 4 --ops 20000 --durable-ops 500 --baseline-ops 50 >/dev/null
"$ROOT_DIR/target/release/tachyk" --data-dir "$BENCH_DIR/sched" bench-scheduler --nodes 50 --pods 1000 >/dev/null

echo "[3/3] Merging profile data and building PGO-optimized binary..."
"$LLVM_PROFDATA" merge -o "$PGO_DIR/merged.profdata" "$PGO_DIR"
RUSTFLAGS="-Cprofile-use=$PGO_DIR/merged.profdata -Cllvm-args=-pgo-warn-missing-function"   cargo build --release -p tachyk-cli --manifest-path "$ROOT_DIR/Cargo.toml"

echo "PGO release binary ready: $ROOT_DIR/target/release/tachyk"
