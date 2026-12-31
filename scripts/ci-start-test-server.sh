#!/usr/bin/env bash
# Start a loopback-only tachyk server for a CI job on ports that the job owns.
# Usage: bash scripts/ci-start-test-server.sh <state-directory> [serve arguments...]
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <state-directory> [serve arguments...]" >&2
  exit 2
fi
: "${GITHUB_ENV:?GITHUB_ENV is required}"

dir="$1"
shift
mkdir -p "$dir"
rm -f -- "$dir/serve.pid"

# Print the inodes of all TCP sockets listening on the given port.
listeners() {
  local hex
  printf -v hex '%04X' "$1"
  local files=(/proc/net/tcp)
  if [ -r /proc/net/tcp6 ]; then
    files+=(/proc/net/tcp6)
  fi
  awk -v suffix=":$hex" \
    'FNR > 1 && $4 == "0A" && substr($2, length($2) - 4) == suffix { print $10 }' \
    "${files[@]}"
}

# Succeed only if this process owns every listener on the port. This prevents
# a health check from accepting a server started by another job on the host.
owns_port() {
  local pid="$1" port="$2" inodes fd target inode owned=" "
  inodes="$(listeners "$port")"
  [ -n "$inodes" ] || return 1
  for fd in /proc/"$pid"/fd/*; do
    target="$(readlink "$fd" 2>/dev/null || true)"
    case "$target" in
      socket:*) owned+="$target " ;;
    esac
  done
  for inode in $inodes; do
    case "$owned" in
      *" socket:[$inode] "*) ;;
      *) return 1 ;;
    esac
  done
  return 0
}

pid=""
stop_server() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=""
  fi
  rm -f -- "$dir/serve.pid"
}
trap stop_server EXIT
trap 'exit 1' HUP INT TERM

for attempt in $(seq 1 10); do
  # Stay below the default Linux ephemeral port range and avoid the fixed
  # ports used by older versions of these workflows.
  native=$((20000 + RANDOM % 10000))
  http=$((20000 + RANDOM % 10000))
  while [ "$http" -eq "$native" ]; do
    http=$((20000 + RANDOM % 10000))
  done
  if [ -n "$(listeners "$native")" ] || [ -n "$(listeners "$http")" ]; then
    continue
  fi

  nohup ./target/debug/tachyk serve \
    --data-dir "$dir/data" \
    --listen "127.0.0.1:$native" \
    --k8s-http "127.0.0.1:$http" \
    "$@" > "$dir/serve.log" 2>&1 < /dev/null &
  pid=$!
  echo "$pid" > "$dir/serve.pid"

  ready=0
  deadline=$((SECONDS + 60))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    if grep -q 'k8s-http server error:' "$dir/serve.log"; then
      break
    fi
    if owns_port "$pid" "$native" && owns_port "$pid" "$http"; then
      if curl --noproxy '*' -fsS --max-time 2 -o /dev/null "http://127.0.0.1:$http/healthz" \
        && kill -0 "$pid" 2>/dev/null \
        && owns_port "$pid" "$native" \
        && owns_port "$pid" "$http"; then
        ready=1
        break
      fi
    fi
    sleep 0.5
  done

  if [ "$ready" -eq 1 ]; then
    printf '%s\n' "$http" > "$dir/http-port"
    printf 'TACHYK_CI_HTTP_PORT=%s\n' "$http" >> "$GITHUB_ENV"
    echo "Started tachyk test server on 127.0.0.1:$http (native port $native)"
    trap - EXIT HUP INT TERM
    exit 0
  fi

  echo "tachyk test server did not start on attempt $attempt" >&2
  cat "$dir/serve.log" >&2
  stop_server
done

echo "::error::tachyk serve did not become ready on ports owned by this job"
exit 1
