#!/usr/bin/env bash
# Collect engineering metrics from the current main branch, independently of GitHub Actions.
set -euo pipefail
umask 077

state="/var/lib/tachyk-full-collector"
repo="$state/repo"
remote="https://github.com/tachyk/tachyk.git"

sync_repository() {
  if [ ! -d "$repo/.git" ]; then
    rm -rf "$repo"
    git init --quiet "$repo" || return 1
    git -C "$repo" remote add origin "$remote" || return 1
  fi
  git -C "$repo" remote set-url origin "$remote" || return 1
  git -C "$repo" sparse-checkout set --cone crates xtask security docs || return 1
  local latest current
  latest=$(timeout 30 git -C "$repo" ls-remote --exit-code origin refs/heads/main | cut -f1) || return 1
  [[ "$latest" =~ ^[0-9a-f]{40}$ ]] || return 1
  current=$(git -C "$repo" rev-parse --verify --quiet HEAD || true)
  if [ "$latest" != "$current" ]; then
    timeout 60 git -C "$repo" fetch --quiet --depth=1 --no-tags origin refs/heads/main || return 1
    timeout 60 git -C "$repo" reset --quiet --hard FETCH_HEAD || return 1
  fi
}

if ! sync_repository; then
  if [ ! -s "$repo/Cargo.lock" ]; then
    echo "full-collector: cannot obtain the tachyk repository" >&2
    exit 1
  fi
  echo "full-collector: warning: repository update failed; using the previous checkout" >&2
fi

exec /usr/local/bin/tachyk-full-collector dev-metrics collect \
  --engineering-only --root "$repo" --backfill-days 7
