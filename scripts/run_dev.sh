#!/bin/bash
# Run APSOVIA locally: the background engine + the web server, stopped together with Ctrl+C.
#
#   scripts/run_dev.sh          # http://127.0.0.1:8080
#   scripts/run_dev.sh 8000     # another port
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${1:-8080}"
PY="$ROOT/.venv/bin/python"
export PYTHONUNBUFFERED=1
cd "$ROOT"

"$PY" manage.py migrate --noinput -v0
"$PY" manage.py createcachetable

"$PY" manage.py run_engine &
ENGINE=$!
trap 'kill $ENGINE 2>/dev/null; wait $ENGINE 2>/dev/null' EXIT INT TERM

echo "APSOVIA: http://127.0.0.1:$PORT  (engine pid $ENGINE). Ctrl+C stops both."
"$PY" manage.py runserver "127.0.0.1:$PORT"
