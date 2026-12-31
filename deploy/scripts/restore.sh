#!/bin/sh
# Restore a backup set (deploy/scripts/backup.sh) into a NEW, EMPTY database, bring it to the current schema
# and check it: docs/OPERATIONS.md §4 steps 3-5, automated. Never restores over an existing database.
#
#   restore.sh BACKUP.dump TARGET_DB
#
# Connection: libpq variables as the OWNER role (PGHOST, PGPORT, PGUSER, PGPASSFILE/~/.pgpass); the owner needs
# CREATEDB, or create TARGET_DB beforehand (empty, owned by the owner) and set RESTORE_DB_EXISTS=1.
# Environment:
#   WEBCHECK_APP_DB_ROLE, WEBCHECK_WORKER_DB_ROLE   the roles migrate re-grants and verify-db checks (required)
#   TARGET_URL      the owner's URL of TARGET_DB for migrate/verify-db (required; or TARGET_URL_FILE)
#   PG_BIN          the server major version's client tools (see backup.sh)
#   WEBCHECK_PYTHON, WEBCHECK_APP_DIR               as in backup.sh
# Exit status 0 only if the restore, migrate and every verify-db check passed and the row counts match the ones
# recorded at backup time (when the set has a .verify.txt).
set -eu
umask 077

[ $# -eq 2 ] || { echo "usage: $0 BACKUP.dump TARGET_DB" >&2; exit 2; }
DUMP=$1 TARGET=$2
: "${WEBCHECK_APP_DB_ROLE:?set WEBCHECK_APP_DB_ROLE}" "${WEBCHECK_WORKER_DB_ROLE:?set WEBCHECK_WORKER_DB_ROLE}"
if [ -n "${TARGET_URL_FILE:-}" ]; then TARGET_URL=$(cat "$TARGET_URL_FILE"); fi
: "${TARGET_URL:?set TARGET_URL (owner URL of the target database) or TARGET_URL_FILE}"
PY=${WEBCHECK_PYTHON:-python3}
APP_DIR=${WEBCHECK_APP_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}

# PGPASSWORD_FILE (not a libpq variable): a password file such as a Docker secret, for containers without ~/.pgpass
if [ -n "${PGPASSWORD_FILE:-}" ]; then PGPASSWORD=$(cat "$PGPASSWORD_FILE"); export PGPASSWORD; fi

log() { printf '%s restore: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
fail() { log "FAILED: $*"; exit 1; }
tool() {
    if [ -n "${PG_BIN:-}" ]; then echo "$PG_BIN/$1"; return; fi
    if [ -n "${MAJOR:-}" ] && [ -x "/usr/lib/postgresql/$MAJOR/bin/$1" ]; then echo "/usr/lib/postgresql/$MAJOR/bin/$1"; return; fi
    command -v "$1"
}
case "$TARGET" in *[!a-z0-9_]*|"") fail "target database name must be lower-case letters, digits and _" ;; esac

base=${DUMP%.dump}
[ -f "$DUMP" ] || fail "$DUMP not found"
if [ -f "$base.sha256" ]; then
    (cd "$(dirname "$DUMP")" && sha256sum --check --quiet "$(basename "$base").sha256") || fail "checksum mismatch: do not use this backup"
    log "checksums OK"
else
    log "WARNING: no $base.sha256: integrity not checked"
fi

MAJOR=
MAJOR=$("$(tool psql)" -X -At -d postgres -c "SELECT current_setting('server_version_num')::int / 10000") || fail "cannot connect"
R_MAJOR=$("$(tool pg_restore)" --version | awk '{print $3}' | cut -d. -f1)
[ "$R_MAJOR" = "$MAJOR" ] || fail "pg_restore is version $R_MAJOR, the server $MAJOR (PG_BIN)"

exists=$("$(tool psql)" -X -At -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = '$TARGET'")   # name checked above
if [ "${RESTORE_DB_EXISTS:-0}" = 1 ]; then
    [ "$exists" = 1 ] || fail "RESTORE_DB_EXISTS=1 but $TARGET does not exist"
    tables=$("$(tool psql)" -X -At -d "$TARGET" -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
    [ "$tables" = 0 ] || fail "$TARGET is not empty ($tables tables): restore only into a new database"
else
    [ "$exists" = 0 ] || fail "$TARGET already exists: restore only into a NEW database (or RESTORE_DB_EXISTS=1 for an empty one)"
    "$(tool createdb)" "$TARGET" || fail "createdb $TARGET (the owner needs CREATEDB, or create it first)"
fi

START=$(date +%s)
# no --no-owner / --no-acl: they drop the ownership and grants the security model depends on
"$(tool pg_restore)" --exit-on-error --single-transaction --dbname="$TARGET" "$DUMP" || fail "pg_restore"
T1=$(date +%s)
log "restored into $TARGET in $((T1 - START)) s"

export WEBCHECK_DATABASE_URL="$TARGET_URL"
unset WEBCHECK_DATABASE_URL_FILE 2>/dev/null || true
(cd "$APP_DIR" && "$PY" -m webcheck migrate) || fail "migrate (schema and role grants)"
OUT=$(mktemp)
trap 'rm -f "$OUT"' EXIT
if (cd "$APP_DIR" && "$PY" -m webcheck verify-db) > "$OUT" 2>&1; then status=0; else status=1; fi
cat "$OUT"
[ $status = 0 ] || fail "verify-db reported FAIL: do not switch the app to $TARGET"
if [ -f "$base.verify.txt" ]; then
    want=$(grep '^rows:' "$base.verify.txt" || true)
    have=$(grep '^rows:' "$OUT" || true)
    if [ -n "$want" ] && [ "$want" != "$have" ]; then
        log "row counts differ from the backup's: backup [$want] restored [$have]"
        exit 1
    fi
    [ -n "$want" ] && log "row counts match the backup's"
fi
log "OK: $TARGET restored, migrated and verified in $(( $(date +%s) - START )) s. Next: docs/OPERATIONS.md §3 and §4 steps 6-8"
