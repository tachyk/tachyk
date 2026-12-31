#!/bin/bash
# Interleaved benchmark suite: 5 builds, 5 rounds each.
set -u
declare -A BINS=(
  [pre186]=/root/bin/tachyk-0300eb2c27f535661bbbbca22da72d8cb3a6581c
  [post186]=/root/bin/tachyk-73d01135b04f9b85580fcef476e3b84ef4d3a7dc
  [pre193]=/root/bin/tachyk-c00471f46954d507380241c6c167ef0d5d82e8f9
  [post193]=/root/bin/tachyk-3fa6e96d3696fd3c1124f79c797599776eaa46c7
  [main]=/root/bin/tachyk-c8cfeaa9cab773c17a8b1f23bad400f91d4112ef
)
ORDER=(pre186 post186 pre193 post193 main)
{
  date -Is
  uname -a
  lscpu | grep -E "Model name|^CPU.s.|Thread|MHz"
  free -m | head -2
  cat /etc/debian_version
  sysctl kernel.io_uring_disabled 2>/dev/null
} > /root/results/host.txt
for round in 1 2 3 4 5; do
  n=${#ORDER[@]}
  for i in 0 1 2 3 4; do
    label=${ORDER[$(( (i + round - 1) % n ))]}
    echo "round $round $label start $(date -Is)"
    /root/runbench.sh "$label" "${BINS[$label]}" "$round"
  done
done
echo SUITE_DONE $(date -Is)
