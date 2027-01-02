#!/usr/bin/env bash
# Production-configuration check (production readiness, final acceptance: "production configuration has been
# tested"). Runs WebCheck exactly as production does, on one machine, with synthetic data only:
#
#   nginx (TLS 1.2+, the lab certificate)  →  gunicorn (WEBCHECK_ENV=production, app role)  →  PostgreSQL
#                                              worker  (python -m webcheck worker, worker role, private vault key)
#
# Secrets come from files (WEBCHECK_*_FILE), the vault uses production keys (no --dev), registration is closed,
# platform administrators must use two-step sign-in, and WebCheck's SSRF policy is the production one (no
# development switches; WEBCHECK_EXTRA_CA_FILE and WEBCHECK_DEV_ALLOW_HOSTS are refused in production). The scan
# target is a synthetic shop on a private address (10.99.0.1, added to the loopback interface), reachable only
# after the internal-target approval with the two-person rule — so target authorisation is exercised at run
# time. Internal-target approvals widen only the isolated browser's egress, and real-target browser runs are
# off in production, so the approved private site is (correctly) still refused by the HTTP scanner; the
# end-to-end scan therefore uses a second copy of the shop on 93.184.215.14 (a public address, bound to the
# loopback interface for the run: no packet leaves the machine, and WebCheck's production SSRF policy is
# unchanged; it simply sees a public site). The driver (production_check.py) then checks the workflow end
# to end and the failure drills.
#
# Usage: selftest/production_check/run.sh OUT_DIR
# Needs: PostgreSQL 16 on 127.0.0.1 (owner URL in WEBCHECK_OWNER_URL), roles webcheck_app/webcheck_worker,
# nginx, gunicorn, root (for the loopback address). Only a database named webcheck_demo_prodcheck is touched.
set -euo pipefail
OUT="${1:?output directory}"
PY="${PYTHON:-python3.13}"
OWNER_URL="${WEBCHECK_OWNER_URL:-postgresql://webcheck:webcheck-ci@127.0.0.1:5432}"
APP_ROLE_PW="${APP_ROLE_PW:-webcheck-app-ci}"; WORKER_ROLE_PW="${WORKER_ROLE_PW:-webcheck-worker-ci}"
DB=webcheck_demo_prodcheck
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"; cd "$ROOT"
RUN="$(mktemp -d)"; mkdir -p "$OUT"
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; [ -f "$RUN/nginx.pid" ] && kill "$(cat "$RUN/nginx.pid")" 2>/dev/null || true
            ip addr del 10.99.0.1/32 dev lo 2>/dev/null || true; ip addr del 93.184.215.14/32 dev lo 2>/dev/null || true
            sed -i '/webcheck-lab/d' /etc/hosts; rm -rf "$RUN"; }
trap cleanup EXIT
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY=127.0.0.1,localhost,10.99.0.1 no_proxy=127.0.0.1,localhost,10.99.0.1

echo "1. database $DB (fresh), migrations, roles, verify-db"
psql "$OWNER_URL/postgres" -qc "DROP DATABASE IF EXISTS $DB" -c "CREATE DATABASE $DB" >/dev/null
export WEBCHECK_DATABASE_URL="$OWNER_URL/$DB"
WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker $PY -m webcheck migrate >/dev/null 2>&1
$PY -m webcheck grant-app-role webcheck_app >/dev/null
$PY -m webcheck grant-worker-role webcheck_worker >/dev/null
WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker $PY -m webcheck verify-db >"$OUT/verify-db.txt"
tail -1 "$OUT/verify-db.txt"

echo "2. secrets as files, production vault keys, TLS for nginx"
mkdir -m 700 "$RUN/secrets"
$PY -c "import secrets; print(secrets.token_hex(32))" > "$RUN/secrets/secret_key"
$PY -c "import secrets; print(secrets.token_hex(24))" > "$RUN/secrets/monitoring_token"
echo "postgresql://webcheck_app:$APP_ROLE_PW@127.0.0.1:5432/$DB" > "$RUN/secrets/app_db"
echo "postgresql://webcheck_worker:$WORKER_ROLE_PW@127.0.0.1:5432/$DB" > "$RUN/secrets/worker_db"
chmod 600 "$RUN"/secrets/*
$PY -m webcheck vault-keygen "$RUN/vault" >/dev/null                     # production keys (no --dev)
mkdir -p "$RUN/tls"; $PY -c "import sys; sys.path.insert(0, 'tests'); from _tls import make_lab_ca; make_lab_ca('$RUN/tls', days=30)"
cp "$RUN/tls/ca.pem" "$OUT/lab-ca.pem"

echo "3. synthetic shop on the private address 10.99.0.1:8080 (plain HTTP, synthetic data)"
ip addr add 10.99.0.1/32 dev lo 2>/dev/null || true
ip addr add 93.184.215.14/32 dev lo 2>/dev/null || true
grep -q "shop.webcheck-lab.test" /etc/hosts || echo "10.99.0.1 shop.webcheck-lab.test" >> /etc/hosts
grep -q "shop.webcheck-lab.example.com" /etc/hosts || echo "93.184.215.14 shop.webcheck-lab.example.com" >> /etc/hosts
$PY demo/demo_app.py --host 127.0.0.1 --port 8079 >/dev/null 2>&1 & pids+=($!)       # the app listens on loopback
$PY - <<'FWD' >/dev/null 2>&1 & pids+=($!)
# a tiny TCP forwarder 10.99.0.1:8080 -> 127.0.0.1:8079 (the demo shop refuses non-loopback binds by design)
import socket, threading
def pipe(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    finally:
        a.close(); b.close()
def serve(addr):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(addr); srv.listen(64)
    while True:
        c, _ = srv.accept(); u = socket.create_connection(("127.0.0.1", 8079))
        threading.Thread(target=pipe, args=(c, u), daemon=True).start(); threading.Thread(target=pipe, args=(u, c), daemon=True).start()
threading.Thread(target=serve, args=(("10.99.0.1", 8080),), daemon=True).start()
serve(("93.184.215.14", 80))
FWD

echo "4. production environment: gunicorn behind nginx, one worker"
cat > "$RUN/prod.env" <<ENV
WEBCHECK_ENV=production
WEBCHECK_SECRET_KEY_FILE=$RUN/secrets/secret_key
WEBCHECK_MONITORING_TOKEN_FILE=$RUN/secrets/monitoring_token
WEBCHECK_TRUST_PROXY=1
WEBCHECK_VAULT_KEY_DIR=$RUN/vault
WEBCHECK_PUBLIC_URL=https://127.0.0.1:9443
WEBCHECK_LOG_FORMAT=json
WEBCHECK_EMBEDDED_WORKERS=0
ENV
set -a; . "$RUN/prod.env"; set +a
unset WEBCHECK_DATABASE_URL
export WEBCHECK_DATABASE_URL_FILE="$RUN/secrets/app_db" WEBCHECK_WORKER_DATABASE_URL_FILE="$RUN/secrets/worker_db"
# the production gunicorn configuration itself (deploy/gunicorn.conf.py: limits, redacting logger, access format,
# forwarded-allow list), bound to loopback; only the log destinations are files here instead of stdout/stderr
GUNICORN_BIND=127.0.0.1:8000 WEB_CONCURRENCY=2 GUNICORN_FORWARDED_ALLOW_IPS=127.0.0.1 \
$PY -m gunicorn -c deploy/gunicorn.conf.py --access-logfile "$OUT/gunicorn-access.log" \
    --error-logfile "$OUT/gunicorn.log" 'app:create_app()' & pids+=($!)
( unset WEBCHECK_DATABASE_URL_FILE; export WEBCHECK_DATABASE_URL_FILE="$RUN/secrets/worker_db"
  exec $PY -m webcheck worker --threads 2 >"$OUT/worker.log" 2>&1 ) & WORKER=$!; pids+=($WORKER)
echo "$WORKER" > "$RUN/worker.pid"
cat > "$RUN/nginx.conf" <<NGINX
worker_processes 1; pid $RUN/nginx.pid; error_log $OUT/nginx-error.log warn;
events { worker_connections 256; }
http {
  access_log $OUT/nginx-access.log; client_body_temp_path $RUN/nb; proxy_temp_path $RUN/np; fastcgi_temp_path $RUN/nf;
  uwsgi_temp_path $RUN/nu; scgi_temp_path $RUN/ns; client_max_body_size 2m; server_tokens off;
  server {
    listen 127.0.0.1:9443 ssl; ssl_certificate $RUN/tls/server.pem; ssl_certificate_key $RUN/tls/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / { proxy_pass http://127.0.0.1:8000; proxy_set_header Host \$host;
                 proxy_set_header X-Forwarded-For \$remote_addr; proxy_set_header X-Forwarded-Proto https; }
  }
}
NGINX
nginx -c "$RUN/nginx.conf"
for _ in $(seq 1 40); do curl -sf --cacert "$RUN/tls/ca.pem" https://127.0.0.1:9443/healthz >/dev/null && break; sleep 0.5; done

echo "5. driver: workflow, security controls and failure drills"
WEBCHECK_OWNER_URL="$OWNER_URL/$DB" RUN="$RUN" OUT="$OUT" WORKER_PID="$WORKER" PY="$PY" \
    $PY selftest/production_check/production_check.py | tee "$OUT/production-check.txt"
echo "6. the production reverse proxy: deploy/nginx/nginx.conf rendered for this machine, nginx -t, its own rules"
$PY selftest/production_check/proxy_check.py "$RUN" "$OUT" "$RUN/tls" "$RUN/secrets/monitoring_token" \
    | tee -a "$OUT/production-check.txt"
