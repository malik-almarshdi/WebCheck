#!/bin/sh
# Create the secrets deploy/docker-compose.prod.yml reads, in deploy/secrets/ (git-ignored), once per deployment.
# Run as root (it sets each file's owner to the uid of the container that reads it):
#
#   sudo deploy/scripts/make-secrets.sh [--host DBHOST] [--db DBNAME]
#
# Existing files are never overwritten (rotate by deleting one file and the matching database password: see
# docs/INCIDENT_RESPONSE.md). Values are random hex (URL-safe), 32 bytes, from openssl or Python's secrets.
# TLS certificates (secrets/tls/) and vault keys (secrets/vault, secrets/vault-public) are separate steps
# (docs/INSTALL.md).
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT="$HERE/secrets"
DBHOST=db
DBNAME=webcheck
while [ $# -gt 0 ]; do
    case "$1" in
        --host) DBHOST=$2; shift 2 ;;
        --db)   DBNAME=$2; shift 2 ;;
        *) echo "usage: $0 [--host DBHOST] [--db DBNAME]" >&2; exit 2 ;;
    esac
done
# DBHOST "db" is the compose service on the host-local internal network: no TLS there. Any other host gets
# sslmode=verify-full (put the server's CA in place and add sslrootcert=... if it is not in the system store).
if [ "$DBHOST" = db ]; then SSL="sslmode=disable"; else SSL="sslmode=verify-full"; fi

WEB_UID=10001      # deploy/Dockerfile (web, migrate)
WORKER_UID=10002   # deploy/Dockerfile.worker
PG_UID=999         # postgres:16 image
NGINX_UID=101      # nginx image

rand() {
    if command -v openssl >/dev/null 2>&1; then openssl rand -hex 32; else python3 -c 'import secrets; print(secrets.token_hex(32))'; fi
}

umask 077
mkdir -p "$OUT" "$OUT/tls" "$OUT/vault" "$OUT/vault-public"
chmod 0711 "$OUT"

# put NAME VALUE UID: write once, mode 0400, owned by UID
put() {
    f="$OUT/$1"
    if [ -e "$f" ]; then echo "kept     $1"; return; fi
    printf '%s\n' "$2" > "$f"
    chown "$3:$3" "$f" 2>/dev/null || echo "warning: could not chown $1 to $3 (run as root)" >&2
    chmod 0400 "$f"
    echo "created  $1"
}
# value of an existing secret (so URLs agree with passwords created earlier)
get() { [ -e "$OUT/$1" ] && head -n1 "$OUT/$1" || true; }

for name in postgres_superuser_password db_owner_password db_app_password db_worker_password; do
    put "$name" "$(rand)" "$PG_UID"
done
OWNER_PW=$(get db_owner_password); APP_PW=$(get db_app_password); WORKER_PW=$(get db_worker_password)
put owner_database_url  "postgresql://webcheck:$OWNER_PW@$DBHOST:5432/$DBNAME?$SSL"         "$WEB_UID"
put app_database_url    "postgresql://webcheck_app:$APP_PW@$DBHOST:5432/$DBNAME?$SSL"       "$WEB_UID"
put worker_database_url "postgresql://webcheck_worker:$WORKER_PW@$DBHOST:5432/$DBNAME?$SSL" "$WORKER_UID"

# The web app and the workers must share WEBCHECK_SECRET_KEY (one value, two files: one per container uid)
KEY=$(get web_secret_key); [ -n "$KEY" ] || KEY=$(rand)
put web_secret_key "$KEY" "$WEB_UID"
put worker_secret_key "$KEY" "$WORKER_UID"
put web_monitoring_token "$(rand)" "$WEB_UID"
# the same token for Prometheus (deploy/monitoring/prometheus.yml: bearer_token_file), readable by its own uid
[ -e "$OUT/prometheus_monitoring_token" ] || { cp "$OUT/web_monitoring_token" "$OUT/prometheus_monitoring_token"; chown 65534:65534 "$OUT/prometheus_monitoring_token" 2>/dev/null || true; \
    chmod 0400 "$OUT/prometheus_monitoring_token"; echo "created  prometheus_monitoring_token"; }

chown "$NGINX_UID:$NGINX_UID" "$OUT/tls" 2>/dev/null || true
chmod 0500 "$OUT/tls"
chown "$WORKER_UID:$WORKER_UID" "$OUT/vault" 2>/dev/null || true
chmod 0700 "$OUT/vault"
chmod 0755 "$OUT/vault-public"
cat <<EOF

Next (docs/INSTALL.md):
  1. TLS: put fullchain.pem and privkey.pem in $OUT/tls/ (owner $NGINX_UID, mode 0400).
  2. Vault key, on a trusted machine:  python -m webcheck vault-keygen <dir>
     <id>.key and <id>.pub -> $OUT/vault/ (owner $WORKER_UID, .key mode 0600); <id>.pub -> $OUT/vault-public/.
     Back the key directory up separately from database backups (docs/BACKUP_RECOVERY.md).
  3. docker compose -f deploy/docker-compose.prod.yml up -d
EOF
