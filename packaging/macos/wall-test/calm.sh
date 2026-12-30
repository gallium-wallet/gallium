#!/bin/sh
# calm.sh [SECONDS], with Gallium open on the page to look at, in a virtual
# machine: whether its processes ask macOS again and again for a service
# their sandbox refuses. macOS does that for some without end, moving the
# keyboard focus each time, until the whole Mac stops responding.
set -eu
s=${1:-15}
pgrep -x gallium-signer >/dev/null || { echo "Gallium is not running" >&2; exit 1; }
from=$(date "+%Y-%m-%d %H:%M:%S")
cpu() { ps -axo time,comm | grep -E 'MacOS/gallium|WindowServer$' | sed 's|/.*/||'; }
echo "CPU time before:"; cpu
sleep "$s"
echo "after $s seconds:"; cpu
n=$(/usr/bin/log show --start "$from" --style compact --predicate 'process BEGINSWITH "gallium" AND eventMessage CONTAINS "failed to do a bootstrap look-up"' | grep -c 'look-up' || true)
echo "refused requests: $n"
[ "$n" -le "$s" ] || { echo "WRONG: more than one a second" >&2; exit 1; }
