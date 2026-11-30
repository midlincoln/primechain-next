#!/bin/bash
# A3.2 N5: the long run's summary from its CSV and events, at any time (running or stopped).
#   summary.sh [OUT_DIR]   (default: the run directory this script was copied into, see stop.sh)
HERE=$(cd "$(dirname "$0")" && pwd)
DEFAULT=$HERE
[ -e "$HERE/../runner.pid" ] && DEFAULT=$(cd "$HERE/.." && pwd)
OUT=${1:-$DEFAULT}
python3 "$HERE/longrun.py" summary --out "$OUT"
