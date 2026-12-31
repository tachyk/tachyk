#!/usr/bin/env bash
# Shared port selection for local test servers.
# Usage: bash scripts/test-server-ports.sh <count>
# Also sourced by scripts/ci-start-test-server.sh.

# Stay below the default Linux ephemeral port range and avoid the fixed
# ports used by older versions of these workflows.
TEST_SERVER_PORT_MIN=20000
TEST_SERVER_PORT_MAX=29999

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

select_test_server_ports() {
  local count="$1" port existing duplicate attempts=0
  local size=$((TEST_SERVER_PORT_MAX - TEST_SERVER_PORT_MIN + 1))
  test_server_ports=()
  while [ "${#test_server_ports[@]}" -lt "$count" ]; do
    attempts=$((attempts + 1))
    if [ "$attempts" -gt $((100 * count)) ]; then
      echo "could not select $count available test server ports" >&2
      return 1
    fi
    port=$((TEST_SERVER_PORT_MIN + RANDOM % size))
    duplicate=0
    if [ "${#test_server_ports[@]}" -gt 0 ]; then
      for existing in "${test_server_ports[@]}"; do
        if [ "$existing" -eq "$port" ]; then
          duplicate=1
          break
        fi
      done
    fi
    [ "$duplicate" -eq 0 ] || continue
    if [ -r /proc/net/tcp ] && [ -n "$(listeners "$port")" ]; then
      continue
    fi
    test_server_ports+=("$port")
  done
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -euo pipefail
  if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^[1-9][0-9]*$ ]]; then
    echo "usage: bash scripts/test-server-ports.sh <count>" >&2
    exit 2
  fi
  select_test_server_ports "$1"
  printf '%s\n' "${test_server_ports[@]}"
fi
