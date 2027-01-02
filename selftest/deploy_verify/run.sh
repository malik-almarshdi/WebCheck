#!/usr/bin/env bash
# Exercises deploy/scripts/verify-deployment.py against WebCheck run as production on this machine: the production
# gunicorn configuration, a separate scan worker (worker database role), and deploy/nginx/nginx.conf rendered for
# loopback by selftest/production_check/proxy_check.py (TLS from a lab CA). It checks that a healthy deployment
# passes, and that each failure the check exists for is caught:
#   wrong version, an untrusted certificate, no live worker, the web tier down.
#
# Usage: selftest/deploy_verify/run.sh OUT_DIR
# Needs: PostgreSQL 16 on 127.0.0.1 with the webcheck owner (URL in WEBCHECK_OWNER_URL) and the roles
# webcheck_app / webcheck_worker; nginx >= 1.25.1 on PATH; python with WebCheck's requirements (PY).
set -euo pipefail
OUT=${1:?usage: run.sh OUT_DIR}; mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd); cd "$ROOT"
PY=${PY:-python3}; OWNER_URL=${WEBCHECK_OWNER_URL:-postgresql://webcheck:webcheck-ci@127.0.0.1:5432}
APP_ROLE_PW=${APP_ROLE_PW:-webcheck-app-ci}; WORKER_ROLE_PW=${WORKER_ROLE_PW:-webcheck-worker-ci}
DB=webcheck_demo_deployverify
RUN=$(mktemp -d); pids=()
cleanup() {
    [ -f "$RUN/prodproxy/nginx.pid" ] && kill "$(cat "$RUN/prodproxy/nginx.pid")" 2>/dev/null
    kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true
    rm -rf -- "${RUN:?}"
}
trap cleanup EXIT
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
VERIFY=("$PY" deploy/scripts/verify-deployment.py https://localhost:9444 --http-port 9080 --wait 20)
expect() {   # expect PASS|FAIL NAME ARGS...: run the check, keep its output, compare the exit code
    local want=$1 name=$2; shift 2
    set +e; "${VERIFY[@]}" "$@" --report "$OUT/$name.json" > "$OUT/$name.txt" 2>&1; local rc=$?; set -e
    local got=PASS; [ "$rc" = 0 ] || got=FAIL
    if [ "$got" = "$want" ]; then echo "OK    $name: $got as expected"; else echo "WRONG $name: $got, expected $want"; BAD=1; fi
    grep -E '^(FAIL|PASS) ' "$OUT/$name.txt" | sed 's/^/      /'
}
BAD=0

echo "1. database $DB, roles, secrets, lab TLS"
psql "$OWNER_URL/postgres" -qc "DROP DATABASE IF EXISTS $DB" -c "CREATE DATABASE $DB" >/dev/null
export WEBCHECK_DATABASE_URL="$OWNER_URL/$DB"
WEBCHECK_APP_DB_ROLE=webcheck_app WEBCHECK_WORKER_DB_ROLE=webcheck_worker $PY -m webcheck migrate >/dev/null 2>&1
$PY -m webcheck grant-app-role webcheck_app >/dev/null
$PY -m webcheck grant-worker-role webcheck_worker >/dev/null
mkdir -m 700 "$RUN/secrets"
$PY -c "import secrets; print(secrets.token_hex(32))" > "$RUN/secrets/secret_key"
$PY -c "import secrets; print(secrets.token_hex(24))" > "$RUN/secrets/monitoring_token"
echo "postgresql://webcheck_app:$APP_ROLE_PW@127.0.0.1:5432/$DB" > "$RUN/secrets/app_db"
echo "postgresql://webcheck_worker:$WORKER_ROLE_PW@127.0.0.1:5432/$DB" > "$RUN/secrets/worker_db"
chmod 600 "$RUN"/secrets/*
$PY -m webcheck vault-keygen "$RUN/vault" >/dev/null
mkdir -p "$RUN/tls"; $PY -c "import sys; sys.path.insert(0, 'tests'); from _tls import make_lab_ca; make_lab_ca('$RUN/tls', days=30)"
unset WEBCHECK_DATABASE_URL

echo "2. production web (gunicorn), a separate worker, deploy/nginx/nginx.conf"
common=(WEBCHECK_ENV=production WEBCHECK_SECRET_KEY_FILE="$RUN/secrets/secret_key"
        WEBCHECK_MONITORING_TOKEN_FILE="$RUN/secrets/monitoring_token" WEBCHECK_VAULT_KEY_DIR="$RUN/vault"
        WEBCHECK_PUBLIC_URL=https://localhost:9444 WEBCHECK_LOG_FORMAT=json WEBCHECK_EMBEDDED_WORKERS=0)
env "${common[@]}" WEBCHECK_TRUST_PROXY=1 WEBCHECK_DATABASE_URL_FILE="$RUN/secrets/app_db" \
    GUNICORN_BIND=127.0.0.1:8000 WEB_CONCURRENCY=2 GUNICORN_FORWARDED_ALLOW_IPS=127.0.0.1 \
    $PY -m gunicorn -c deploy/gunicorn.conf.py --access-logfile "$OUT/gunicorn-access.log" \
    --error-logfile "$OUT/gunicorn.log" 'app:create_app()' > "$OUT/web-stdout.log" 2>&1 & WEB=$!; pids+=("$WEB")
env "${common[@]}" WEBCHECK_DATABASE_URL_FILE="$RUN/secrets/worker_db" \
    $PY -m webcheck worker --threads 2 > "$OUT/worker.log" 2>&1 & WORKER=$!; pids+=("$WORKER")
rendered=$($PY -c "import sys; sys.path.insert(0, 'selftest/production_check'); import proxy_check; print(proxy_check.render(*sys.argv[1:]))" \
       "$RUN" "$OUT" "$RUN/tls")
conf=${rendered##*$'\n'}                  # the path is the last line; render() prints its lab-only notes first
[ "$rendered" = "$conf" ] || printf '   %s\n' "${rendered%$'\n'*}"
nginx -t -c "$conf" 2> "$OUT/nginx-t.txt"; nginx -c "$conf"
echo "   nginx: $(nginx -v 2>&1)"
for _ in $(seq 1 60); do curl -sf --noproxy '*' -o /dev/null http://127.0.0.1:8000/healthz && break; sleep 0.5; done
TOKEN=(--monitoring-token-file "$RUN/secrets/monitoring_token" --details-url http://127.0.0.1:8000)   # internal, as Prometheus
VERSION=$($PY -c "import version; print(version.__version__)")

echo "3. the checks"
expect PASS healthy --ca-file "$RUN/tls/ca.pem" "${TOKEN[@]}" --expect-version "$VERSION" --min-workers 1
expect FAIL wrong-version --ca-file "$RUN/tls/ca.pem" "${TOKEN[@]}" --expect-version 0.0.0-not-deployed
expect FAIL untrusted-certificate "${TOKEN[@]}"          # the lab certificate is not in the system store
expect FAIL certificate-expiring --ca-file "$RUN/tls/ca.pem" --min-cert-days 365   # the lab certificate lasts 30 days
kill "$WORKER"; wait "$WORKER" 2>/dev/null || true
echo "   worker stopped; waiting 125 s for its heartbeat to lapse (WORKER_SEEN_SECONDS = 120)"
sleep 125
expect FAIL no-live-worker --ca-file "$RUN/tls/ca.pem" "${TOKEN[@]}" --min-workers 1
kill "$WEB"; wait "$WEB" 2>/dev/null || true
expect FAIL web-down --ca-file "$RUN/tls/ca.pem" "${TOKEN[@]}"

echo; if [ "$BAD" = 0 ]; then echo "DEPLOY VERIFY SELFTEST: ALL AS EXPECTED"; else echo "DEPLOY VERIFY SELFTEST: UNEXPECTED RESULTS"; fi
exit "$BAD"
