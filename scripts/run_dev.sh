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
# Syslog receiver for firewalls (UDP+TCP 5514). Only senders registered in Log Sources are accepted.
# Set SYSLOG_PORT=0 to skip it, or another port to move it.
SYSLOG_PORT="${SYSLOG_PORT:-5514}"
SYSLOG=""
if [ "$SYSLOG_PORT" != "0" ]; then
  "$PY" manage.py run_syslog --port "$SYSLOG_PORT" &
  SYSLOG=$!
fi
trap 'kill $ENGINE $SYSLOG 2>/dev/null; wait $ENGINE $SYSLOG 2>/dev/null' EXIT INT TERM

echo "APSOVIA: http://127.0.0.1:$PORT  (engine pid $ENGINE${SYSLOG:+, syslog :$SYSLOG_PORT pid $SYSLOG}). Ctrl+C stops all."
"$PY" manage.py runserver "127.0.0.1:$PORT"
