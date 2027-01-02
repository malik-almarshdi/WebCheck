#!/bin/sh
# Backup-and-restore drill (docs/BACKUP_RECOVERY.md, docs/OPERATIONS.md §5) against a PostgreSQL server you
# control, with throw-away databases named webcheck_demo_drill*. It runs the same scripts operators use:
#   1. create webcheck_demo_drill, migrate, grant the app and worker roles, fill it through the app (synthetic);
#   2. deploy/scripts/backup.sh  (dump, roles, verify-db at backup time, checksums, textfile metric);
#   3. deploy/scripts/restore.sh into webcheck_demo_drill_restored (checksum, restore, migrate, verify-db, rows);
#   4. extra checks on the copy: row-level security, append-only audit trail, membership history;
#   5. a restore with --no-acl into webcheck_demo_drill_noacl must be reported FAIL by verify-db;
#   6. a summary for the drill log, then the drill databases are dropped (KEEP_DRILL_DBS=1 keeps them).
#
#   DRILL_OWNER_URL=postgresql://webcheck:...@127.0.0.1:5432/postgres \
#   DRILL_APP_URL=postgresql://webcheck_app:...@127.0.0.1:5432/x \
#   DRILL_WORKER_URL=postgresql://webcheck_worker:...@127.0.0.1:5432/x  deploy/scripts/drill.sh
#
# (the database part of the URLs is replaced). The owner role needs CREATEDB. PG_BIN as in backup.sh.
set -eu
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
APP_DIR=$(cd "$HERE/../.." && pwd)
PY=${WEBCHECK_PYTHON:-python3}
: "${DRILL_OWNER_URL:?}" "${DRILL_APP_URL:?}" "${DRILL_WORKER_URL:?}"
SRC=webcheck_demo_drill RESTORED=webcheck_demo_drill_restored NOACL=webcheck_demo_drill_noacl

with_db() { "$PY" -c 'import sys; from sqlalchemy.engine import make_url as m; print(m(sys.argv[1]).set(database=sys.argv[2]).render_as_string(hide_password=False))' "$1" "$2"; }
part() { "$PY" -c 'import sys; from sqlalchemy.engine import make_url as m; u=m(sys.argv[1]); print({"host":u.host or "127.0.0.1","port":u.port or 5432,"user":u.username,"password":u.password or ""}[sys.argv[2]])' "$1" "$2"; }
role() { part "$1" user; }

WORK=$(mktemp -d)
PASSFILE="$WORK/pgpass"
printf '%s:%s:*:%s:%s\n' "$(part "$DRILL_OWNER_URL" host)" "$(part "$DRILL_OWNER_URL" port)" \
    "$(part "$DRILL_OWNER_URL" user)" "$(part "$DRILL_OWNER_URL" password)" > "$PASSFILE"
chmod 0600 "$PASSFILE"
# assigned first, exported after: `export X="$(...)"` would hide a failing substitution from `set -e` (SC2155)
PGHOST=$(part "$DRILL_OWNER_URL" host); PGPORT=$(part "$DRILL_OWNER_URL" port); PGUSER=$(part "$DRILL_OWNER_URL" user)
WEBCHECK_APP_DB_ROLE=$(role "$DRILL_APP_URL"); WEBCHECK_WORKER_DB_ROLE=$(role "$DRILL_WORKER_URL")
export PGHOST PGPORT PGUSER PGPASSFILE="$PASSFILE" WEBCHECK_APP_DB_ROLE WEBCHECK_WORKER_DB_ROLE
export WEBCHECK_APP_DIR="$APP_DIR" WEBCHECK_PYTHON="$PY"

psql_admin() { "${PG_BIN:+$PG_BIN/}psql" -X -q -v ON_ERROR_STOP=1 -d postgres "$@"; }
drop_all() {
    for db in $SRC $RESTORED $NOACL; do psql_admin -c "DROP DATABASE IF EXISTS $db WITH (FORCE)"; done
}
cleanup() { [ "${KEEP_DRILL_DBS:-0}" = 1 ] || drop_all; rm -rf "$WORK"; }
trap cleanup EXIT

drop_all
psql_admin -c "CREATE DATABASE $SRC"
OWNER_SRC=$(with_db "$DRILL_OWNER_URL" $SRC)
(cd "$APP_DIR" && WEBCHECK_DATABASE_URL="$OWNER_SRC" "$PY" -m webcheck migrate) > "$WORK/migrate.log" 2>&1 \
    || { cat "$WORK/migrate.log"; exit 1; }
"$PY" "$HERE/drill_helper.py" populate "$(with_db "$DRILL_APP_URL" $SRC)"

T0=$(date +%s.%N)
DUMP=$(PGDATABASE=$SRC BACKUP_DIR="$WORK/backups" TEXTFILE_DIR="$WORK" KEEP=3 WEBCHECK_DATABASE_URL="$OWNER_SRC" \
       "$HERE/backup.sh")
T1=$(date +%s.%N)
TARGET_URL=$(with_db "$DRILL_OWNER_URL" $RESTORED) "$HERE/restore.sh" "$DUMP" $RESTORED > "$WORK/restore.log" 2>&1 \
    || { cat "$WORK/restore.log"; echo "DRILL FAILED: restore"; exit 1; }
T2=$(date +%s.%N)
"$PY" "$HERE/drill_helper.py" check "$(with_db "$DRILL_APP_URL" $RESTORED)" "$(with_db "$DRILL_OWNER_URL" $RESTORED)" \
    > "$WORK/checks.log" || { cat "$WORK/checks.log"; echo "DRILL FAILED: checks on the restored copy"; exit 1; }

# a restore that drops the grants must be caught
psql_admin -c "CREATE DATABASE $NOACL"
"${PG_BIN:+$PG_BIN/}pg_restore" --exit-on-error --single-transaction --no-acl --dbname=$NOACL "$DUMP"
if (cd "$APP_DIR" && WEBCHECK_DATABASE_URL="$(with_db "$DRILL_OWNER_URL" $NOACL)" "$PY" -m webcheck verify-db) \
        > "$WORK/noacl.log" 2>&1; then
    cat "$WORK/noacl.log"; echo "DRILL FAILED: a --no-acl restore was not reported"; exit 1
fi
grep -q "^FAIL" "$WORK/noacl.log" || { cat "$WORK/noacl.log"; echo "DRILL FAILED: no FAIL line for --no-acl"; exit 1; }

SERVER=$(psql_admin -At -c "SHOW server_version")
REV=$(cd "$APP_DIR" && WEBCHECK_DATABASE_URL="$OWNER_SRC" "$PY" -m webcheck current 2>/dev/null | awk '{print $1}' | tail -n1)
PASSES=$(grep -c '^PASS' "$WORK/restore.log" || true)
FAILS=$(grep -c '^FAIL' "$WORK/restore.log" || true)
echo "==== WebCheck backup-and-restore drill: PASSED ===="
echo "date (UTC):        $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "server:            PostgreSQL $SERVER; client $("${PG_BIN:+$PG_BIN/}pg_dump" --version | awk '{print $3}'); schema $REV"
echo "dump:              $(wc -c < "$DUMP" | tr -d ' ') bytes, custom format; roles file $(wc -l < "${DUMP%.dump}.roles.sql" | tr -d ' ') lines"
echo "backup time:       $(awk "BEGIN{printf \"%.2f\", $T1 - $T0}") s (dump, roles, verify-db, checksums)"
echo "restore time:      $(awk "BEGIN{printf \"%.2f\", $T2 - $T1}") s (checksum, pg_restore, migrate, verify-db)"
echo "verify-db:         $PASSES PASS, $FAILS FAIL on the restored copy"
grep '^rows:' "$WORK/restore.log" | sed 's/^/                   /'
echo "row counts:        $(grep -q 'row counts match' "$WORK/restore.log" && echo 'match the backup' || echo 'NOT compared')"
sed 's/^/copy checks:       /' "$WORK/checks.log"
echo "--no-acl restore:  reported by verify-db ($(grep -c '^FAIL' "$WORK/noacl.log") FAIL lines)"
echo "textfile metric:   $(grep '^webcheck_backup_last_success_timestamp_seconds' "$WORK/webcheck_backup.prom")"
