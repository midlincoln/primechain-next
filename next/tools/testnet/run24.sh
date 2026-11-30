#!/bin/bash
# A3.2 N5: starts the long run of the local testnet, detached (docs/local-testnet.md).
#   run24.sh OUT_DIR BUILD_DIR [HOURS] [BASE_PORT] [MINER_PERIOD_MS]
# Everything runs in ONE systemd --user scope: MemoryMax=600M, no swap, CPUQuota=25%, nice 19; inside it each
# process has its own memory.max (validators 150 MB). The binaries and scripts are copied to OUT_DIR/bin first,
# so a rebuild never changes what the run restarts. Stop it with stop.sh OUT_DIR; summary.sh OUT_DIR at any time.
set -euo pipefail
OUT=${1:?OUT_DIR}
BUILD=${2:?BUILD_DIR}
HOURS=${3:-24}
BASE=${4:-20200}
PERIOD=${5:-4000}
shift $(( $# < 5 ? $# : 5 ))   # anything after is passed to longrun.py (e.g. --fault-min 1 --fault-max 2)
HERE=$(cd "$(dirname "$0")" && pwd)
avail=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
if [ "$avail" -lt 700 ]; then echo "only ${avail} MB available; not starting (need 700)"; exit 1; fi
if [ -e "$OUT/runner.pid" ] && kill -0 "$(cat "$OUT/runner.pid")" 2>/dev/null; then echo "already running: $OUT"; exit 1; fi
mkdir -p "$OUT/bin"
for b in primechain-next-validator primechain-next-miner primechain-next-wallet primechain-next-relay; do
  cp "$BUILD/$b" "$OUT/bin/$b"
done
cp "$HERE/testnet.py" "$HERE/longrun.py" "$HERE/stop.sh" "$HERE/summary.sh" "$OUT/bin/"
export XDG_RUNTIME_DIR=/run/user/$(id -u)
setsid nohup systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=600M -p MemorySwapMax=0 -p CPUQuota=25% \
  nice -n 19 python3 "$OUT/bin/longrun.py" run --out "$OUT" --bindir "$OUT/bin" --hours "$HOURS" --base "$BASE" \
  --period-ms "$PERIOD" "$@" > "$OUT/runner.out" 2>&1 < /dev/null &
for _ in $(seq 1 30); do
  [ -s "$OUT/runner.pid" ] && break
  sleep 1
done
echo "started: runner pid $(cat "$OUT/runner.pid" 2>/dev/null || echo '?'), cgroup $(cat "$OUT/cgroup" 2>/dev/null || echo '?')"
echo "events: $OUT/events.log  samples: $OUT/samples.csv"
