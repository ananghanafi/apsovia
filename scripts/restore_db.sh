#!/bin/bash
# Restore the APSOVIA database from a backup made by scripts/backup_db.sh.
#
#   scripts/restore_db.sh                      # list available backups
#   scripts/restore_db.sh <file.dump>          # restore that backup (asks for confirmation)
#
# Restoring REPLACES the current data. Stop the dev server first.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGBIN="${PGBIN:-/Applications/Postgres.app/Contents/Versions/latest/bin}"
[ -x "$PGBIN/pg_restore" ] || PGBIN="$(dirname "$(command -v pg_restore)")"
envval() { { grep -E "^$1=" "$ROOT/.env" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
DB="$(envval POSTGRES_DB)"; DB="${DB:-apsovia}"
USER_="$(envval POSTGRES_USER)"; USER_="${USER_:-postgres}"
HOST="$(envval POSTGRES_HOST)"; HOST="${HOST:-localhost}"
PORT="$(envval POSTGRES_PORT)"; PORT="${PORT:-5432}"
PW="$(envval POSTGRES_PASSWORD)"
DIR="$(envval BACKUP_DIR)"; DIR="${DIR:-$HOME/APSOVIA-backups}"
BKEY="$(envval BACKUP_ENCRYPTION_KEY)"
PY="$ROOT/.venv/bin/python"

if [ $# -lt 1 ]; then
  echo "Backups in $DIR (newest first):"
  ls -lt "$DIR"/apsovia-*.dump* 2>/dev/null || echo "  (none)"
  exit 0
fi
FILE="$1"
[ -f "$FILE" ] || { echo "No such file: $FILE"; exit 1; }
if [[ "$FILE" == *.enc ]]; then
  [ -n "$BKEY" ] || { echo "This backup is encrypted: set BACKUP_ENCRYPTION_KEY in .env"; exit 1; }
  umask 077
  PLAIN="$(mktemp "$DIR/.restore-XXXXXX")"
  trap 'rm -f "$PLAIN"' EXIT
  BACKUP_ENCRYPTION_KEY="$BKEY" "$PY" "$ROOT/scripts/backup_crypt.py" decrypt "$FILE" "$PLAIN"
  FILE="$PLAIN"
fi
"$PGBIN/pg_restore" --list "$FILE" > /dev/null || { echo "Not a readable backup: $FILE"; exit 1; }

echo "This replaces ALL data in database '$DB' on $HOST:$PORT with:"
echo "  $FILE"
read -r -p "Type the database name ($DB) to continue: " ans
[ "$ans" = "$DB" ] || { echo "Cancelled."; exit 1; }

if [ -n "$PW" ]; then export PGPASSWORD="$PW"; fi
"$PGBIN/pg_restore" -h "$HOST" -p "$PORT" -U "$USER_" -d "$DB" --clean --if-exists --no-owner "$FILE"
echo "Restored. Start the server again and sign in."
