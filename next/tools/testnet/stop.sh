#!/bin/bash
# A3.2 N5: stops the long run cleanly: a STOP file; the runner stops its own processes (validators save their
# state), writes summary.txt and exits. If it has not exited after 120 s, everything in the run's own cgroup is
# killed (cgroup.kill of that one scope: nothing else on the host).
#   stop.sh [OUT_DIR]   (default: the directory this script sits in, minus /bin, if it holds runner.pid)
HERE=$(cd "$(dirname "$0")" && pwd)
DEFAULT=$HERE
[ -e "$HERE/../runner.pid" ] && DEFAULT=$(cd "$HERE/.." && pwd)
OUT=${1:-$DEFAULT}
[ -e "$OUT/runner.pid" ] || { echo "no runner.pid in $OUT"; exit 1; }
touch "$OUT/STOP"
pid=$(cat "$OUT/runner.pid")
for _ in $(seq 1 120); do
  if ! kill -0 "$pid" 2>/dev/null; then echo "stopped"; cat "$OUT/summary.txt" 2>/dev/null; exit 0; fi
  sleep 1
done
cg=$(cat "$OUT/cgroup" 2>/dev/null || true)
case "$cg" in
  /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/*.scope)
    echo "runner did not exit in 120 s; killing its own scope $cg"
    echo 1 > "$cg/cgroup.kill" ;;
  *) echo "runner did not exit and no cgroup is recorded; runner pid $pid"; exit 1 ;;
esac
