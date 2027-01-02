#!/bin/sh
# Logical backup of WebCheck's database (docs/BACKUP_RECOVERY.md, docs/OPERATIONS.md §2):
#   <stamp>.dump         pg_dump --format=custom (grants, RLS policies, triggers, functions included)
#   <stamp>.roles.sql    pg_dumpall --roles-only --no-role-passwords (roles are not in a database dump)
#   <stamp>.verify.txt   `python -m webcheck verify-db` at backup time (its rows: line is what a restore is
#                        compared with), when WEBCHECK_DATABASE_URL is set
#   <stamp>.sha256       checksums of the three
# keeps the newest KEEP sets, and on success writes webcheck_backup_last_success_timestamp_seconds for the
# node-exporter textfile collector (alert: deploy/monitoring/webcheck-alerts.yml, WebCheckBackupTooOld).
#
# Connection: libpq variables as the OWNER role (PGHOST, PGPORT, PGUSER, PGDATABASE, and PGPASSFILE or ~/.pgpass,
# or PGPASSWORD_FILE; never a password on the command line). Settings (environment):
#   BACKUP_DIR      where sets are written (required; mode 0700, encrypted storage; never next to the vault keys)
#   KEEP            sets to keep (default 14)
#   PG_BIN          directory of pg_dump/pg_dumpall/pg_restore/psql of the SERVER's major version (default: PATH,
#                   or /usr/lib/postgresql/<major>/bin when it exists)
#   TEXTFILE_DIR    node-exporter textfile directory (optional, e.g. /var/lib/node_exporter/textfile)
#   WEBCHECK_PYTHON python with WebCheck installed, for verify-db (default: python3); WEBCHECK_APP_DIR its code
#
# The vault's PRIVATE keys are NOT in this backup and must not be: back WEBCHECK_VAULT_KEY_DIR up separately
# (a database backup without the keys cannot open stored credentials; keys without the database expose nothing).
set -eu
umask 077

: "${BACKUP_DIR:?set BACKUP_DIR}"
KEEP=${KEEP:-14}
TEXTFILE_DIR=${TEXTFILE_DIR:-}
PY=${WEBCHECK_PYTHON:-python3}
APP_DIR=${WEBCHECK_APP_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
DB=${PGDATABASE:-webcheck}

# PGPASSWORD_FILE (not a libpq variable): a password file such as a Docker secret, for containers without ~/.pgpass
if [ -n "${PGPASSWORD_FILE:-}" ]; then PGPASSWORD=$(cat "$PGPASSWORD_FILE"); export PGPASSWORD; fi

log() { printf '%s backup: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }
fail() { log "FAILED: $*"; exit 1; }
# review IR-09: KEEP=0, empty or not a number would make retention delete every set, the new one included
case $KEEP in ''|*[!0-9]*|0*) fail "KEEP must be a positive whole number (got '$KEEP')" ;; esac

tool() {    # tool NAME: the server-major-version client
    if [ -n "${PG_BIN:-}" ]; then echo "$PG_BIN/$1"; return; fi
    if [ -n "${MAJOR:-}" ] && [ -x "/usr/lib/postgresql/$MAJOR/bin/$1" ]; then echo "/usr/lib/postgresql/$MAJOR/bin/$1"; return; fi
    command -v "$1"
}

MAJOR=
MAJOR=$("$(tool psql)" -X -At -d "$DB" -c "SELECT current_setting('server_version_num')::int / 10000") \
    || fail "cannot connect to database $DB (check PGHOST/PGUSER/PGPASSFILE)"
DUMP_MAJOR=$("$(tool pg_dump)" --version | awk '{print $3}' | cut -d. -f1)
[ "$DUMP_MAJOR" = "$MAJOR" ] || fail "pg_dump is version $DUMP_MAJOR, the server $MAJOR: use the server's client tools (PG_BIN)"

mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
PART="$BACKUP_DIR/.partial-$STAMP"
mkdir "$PART"
trap 'rm -rf "$PART"' EXIT
NAME="webcheck-$DB-$STAMP"

START=$(date +%s)
"$(tool pg_dump)" --format=custom --file="$PART/$NAME.dump" "$DB" || fail "pg_dump"
"$(tool pg_restore)" --list "$PART/$NAME.dump" > /dev/null || fail "pg_restore --list cannot read the dump"
"$(tool pg_dumpall)" --roles-only --no-role-passwords --database="$DB" > "$PART/$NAME.roles.sql" || fail "pg_dumpall --roles-only"
if [ -n "${WEBCHECK_DATABASE_URL:-}${WEBCHECK_DATABASE_URL_FILE:-}" ]; then
    if (cd "$APP_DIR" && "$PY" -m webcheck verify-db) > "$PART/$NAME.verify.txt" 2>&1; then
        log "verify-db at backup time: all PASS"
    else
        log "WARNING: verify-db reported problems at backup time (kept in $NAME.verify.txt); investigate"
    fi
fi
(cd "$PART" && sha256sum -- "$NAME".* > "$NAME.sha256")
SIZE=$(wc -c < "$PART/$NAME.dump" | tr -d ' ')
for f in "$PART"/*; do mv "$f" "$BACKUP_DIR/"; done
END=$(date +%s)
log "wrote $BACKUP_DIR/$NAME.dump ($SIZE bytes, $((END - START)) s) and its roles, checksums$( [ -e "$BACKUP_DIR/$NAME.verify.txt" ] && echo ', verify-db output')"

# retention: keep the newest KEEP sets (by name: the stamp sorts by time)
# (a glob, not `ls | grep`: names are matched exactly and never word-split; shellcheck SC2010)
for f in "$BACKUP_DIR"/webcheck-"$DB"-*.dump; do
    [ -e "$f" ] && printf '%s\n' "${f##*/}"
done | grep -E "^webcheck-$DB-[0-9]{8}T[0-9]{6}Z\.dump$" | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
    base=${old%.dump}
    rm -f -- "$BACKUP_DIR/$base".dump "$BACKUP_DIR/$base".roles.sql "$BACKUP_DIR/$base".verify.txt "$BACKUP_DIR/$base".sha256
    log "removed old set $base"
done

if [ -n "$TEXTFILE_DIR" ]; then
    tmp="$TEXTFILE_DIR/.webcheck_backup.prom.$$"
    {
        echo "# HELP webcheck_backup_last_success_timestamp_seconds Unix time of the last successful WebCheck backup."
        echo "# TYPE webcheck_backup_last_success_timestamp_seconds gauge"
        echo "webcheck_backup_last_success_timestamp_seconds{database=\"$DB\"} $END"
        echo "# HELP webcheck_backup_last_size_bytes Size of the last WebCheck database dump."
        echo "# TYPE webcheck_backup_last_size_bytes gauge"
        echo "webcheck_backup_last_size_bytes{database=\"$DB\"} $SIZE"
        echo "# HELP webcheck_backup_last_duration_seconds Duration of the last WebCheck backup."
        echo "# TYPE webcheck_backup_last_duration_seconds gauge"
        echo "webcheck_backup_last_duration_seconds{database=\"$DB\"} $((END - START))"
    } > "$tmp"
    chmod 0644 "$tmp"
    mv "$tmp" "$TEXTFILE_DIR/webcheck_backup.prom"
fi
log "reminder: the vault key directory is backed up SEPARATELY (docs/BACKUP_RECOVERY.md)"
echo "$BACKUP_DIR/$NAME.dump"
