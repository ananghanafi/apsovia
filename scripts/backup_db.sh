#!/bin/bash
# Back up the APSOVIA PostgreSQL database.
#
#   scripts/backup_db.sh            # one backup now
#
# Reads POSTGRES_* from .env. Writes a compressed custom-format dump to
# $BACKUP_DIR (default ~/APSOVIA-backups, outside the project and outside git),
# checks that the dump can be read back, and deletes dumps older than
# $BACKUP_KEEP_DAYS days (default 14).
#
# With BACKUP_ENCRYPTION_KEY set in .env the dump is encrypted (AES-256-GCM,
# scripts/backup_crypt.py) and only the .dump.enc file is kept. Keep a copy of
# that key in a password manager: without it the backups cannot be restored.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PGBIN="${PGBIN:-/Applications/Postgres.app/Contents/Versions/latest/bin}"
[ -x "$PGBIN/pg_dump" ] || PGBIN="$(dirname "$(command -v pg_dump)")"

# Read only the settings we need from .env (no `source`, so values are never executed).
envval() { { grep -E "^$1=" "$ROOT/.env" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }
DB="$(envval POSTGRES_DB)"; DB="${DB:-apsovia}"
USER_="$(envval POSTGRES_USER)"; USER_="${USER_:-postgres}"
HOST="$(envval POSTGRES_HOST)"; HOST="${HOST:-localhost}"
PORT="$(envval POSTGRES_PORT)"; PORT="${PORT:-5432}"
PW="$(envval POSTGRES_PASSWORD)"
DIR="$(envval BACKUP_DIR)"; DIR="${DIR:-$HOME/APSOVIA-backups}"
KEEP="$(envval BACKUP_KEEP_DAYS)"; KEEP="${KEEP:-14}"
BKEY="$(envval BACKUP_ENCRYPTION_KEY)"
PY="$ROOT/.venv/bin/python"

# Dumps contain password hashes and MFA data: refuse to write them unencrypted unless explicitly allowed.
if [ -z "$BKEY" ] && [ "$(envval ALLOW_UNENCRYPTED_BACKUP)" != "1" ]; then
  echo "BACKUP_ENCRYPTION_KEY is not set in .env, so no backup was made." >&2
  echo "Generate one with: python scripts/backup_crypt.py newkey   (or set ALLOW_UNENCRYPTED_BACKUP=1 to accept plaintext dumps)" >&2
  exit 1
fi

umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$DIR/apsovia-$STAMP.dump"
LOG="$DIR/backup.log"

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOG"; }

if [ -n "$PW" ]; then export PGPASSWORD="$PW"; fi
if ! "$PGBIN/pg_dump" -h "$HOST" -p "$PORT" -U "$USER_" -d "$DB" -Fc -Z 6 -f "$OUT.part"; then
  rm -f "$OUT.part"
  log "FAILED: pg_dump of $DB"
  exit 1
fi
# Verify the archive is readable before keeping it.
if ! "$PGBIN/pg_restore" --list "$OUT.part" > /dev/null; then
  rm -f "$OUT.part"
  log "FAILED: dump of $DB is not readable"
  exit 1
fi
mv "$OUT.part" "$OUT"
if [ -n "$BKEY" ]; then
  # Encrypt, prove the encrypted copy decrypts to the same bytes, then drop the plaintext.
  if BACKUP_ENCRYPTION_KEY="$BKEY" "$PY" "$ROOT/scripts/backup_crypt.py" encrypt "$OUT" "$OUT.enc" \
     && BACKUP_ENCRYPTION_KEY="$BKEY" "$PY" "$ROOT/scripts/backup_crypt.py" decrypt "$OUT.enc" "$OUT.check" \
     && cmp -s "$OUT" "$OUT.check"; then
    rm -f "$OUT" "$OUT.check"
    OUT="$OUT.enc"
  else
    rm -f "$OUT" "$OUT.enc" "$OUT.check"
    log "FAILED: encrypting the backup of $DB (no backup kept)"
    exit 1
  fi
else
  log "WARNING: ALLOW_UNENCRYPTED_BACKUP=1, backup stored unencrypted"
fi
log "OK: $OUT ($(du -h "$OUT" | cut -f1))"

# Retention: delete old dumps, but always keep the newest 3.
find "$DIR" -name 'apsovia-*.dump*' -type f -mtime +"$KEEP" -print0 \
  | xargs -0 ls -t 2>/dev/null | tail -n +4 | while read -r f; do rm -f "$f"; log "Deleted old backup $f"; done
