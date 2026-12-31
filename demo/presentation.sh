#!/usr/bin/env bash
# A clean presentation environment, on loopback with synthetic data only: WebCheck over HTTPS (a throw-away lab
# CA made for this run), one scan worker, the demo shop with planted defects (:8811), its fixed build (:8812) and
# a third copy used to show a fix and a retest (:8813). demo/presentation.py then fills it: four accounts with
# different roles, one project, the websites, scans, reviewed findings, a retest and the reports.
#
#   WEBCHECK_DATABASE_URL=postgresql://<owner>:<pw>@127.0.0.1:5432/webcheck_demo_presentation \
#   WEBCHECK_APP_DATABASE_URL=postgresql://webcheck_app:<pw>@127.0.0.1:5432/webcheck_demo_presentation \
#   WEBCHECK_WORKER_DATABASE_URL=postgresql://webcheck_worker:<pw>@127.0.0.1:5432/webcheck_demo_presentation \
#   PLAYWRIGHT_BROWSERS_PATH=... sudo -E demo/presentation.sh [OUT]
#
# Branding is a setting: WEBCHECK_BRAND_SUFFIX / WEBCHECK_BRAND_TAGLINE (off unless set). Nothing is deployed and
# no internal or external system is contacted. Ctrl+C stops everything.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
OUT="${1:-demo-presentation}"
PY="${PYTHON:-python3}"
: "${WEBCHECK_DATABASE_URL:?owner URL of a local webcheck_demo* database}"
export WEBCHECK_OWNER_DATABASE_URL="$WEBCHECK_DATABASE_URL"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
# FR-06: a lab run on loopback with synthetic targets only; on a machine where this script runs as root without
# user namespaces the browser would otherwise be refused (never set this for real targets)
[ "$(id -u)" = 0 ] && export WEBCHECK_BROWSER_ALLOW_HOST_ROOT="${WEBCHECK_BROWSER_ALLOW_HOST_ROOT:-1}"
export NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1
PORT="${WEBCHECK_PORT:-5100}"
export WEBCHECK_HOST=127.0.0.1 WEBCHECK_PORT="$PORT" WEBCHECK_ENV=development FLASK_DEBUG=0 WEBCHECK_DEBUG=0
$PY - <<'PYCHECK'
import os, sys
from sqlalchemy.engine import make_url
for key in ("WEBCHECK_DATABASE_URL", "WEBCHECK_APP_DATABASE_URL", "WEBCHECK_WORKER_DATABASE_URL"):
    u = make_url(os.environ[key])
    if u.query or (u.host or "localhost") not in ("127.0.0.1", "localhost", "::1") \
            or not (u.database or "").startswith("webcheck_demo"):
        sys.exit(f"{key}: only a local database named webcheck_demo* is accepted")
PYCHECK
RUN="$(mktemp -d)"; mkdir -p "$OUT"
export WEBCHECK_DEMO_PASSWORD="demo-$($PY -c 'import secrets; print(secrets.token_hex(6))')"
export WEBCHECK_DEMO_API_TOKEN="demo-api-$($PY -c 'import secrets; print(secrets.token_hex(8))')"
export WEBCHECK_SECRET_KEY="$($PY -c 'import secrets; print(secrets.token_hex(32))')"
export WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1 WEBCHECK_EMBEDDED_WORKERS=0 WEBCHECK_VAULT_KEY_DIR="$RUN/vault"
export WEBCHECK_BROWSER_TESTING=local WEBCHECK_ORG_NAME="${WEBCHECK_ORG_NAME:-Northwind Market (demonstration, synthetic data)}"
role_of() { $PY -c "import os, sys; from sqlalchemy.engine import make_url; print(make_url(os.environ[sys.argv[1]]).username)" "$1"; }
$PY -m webcheck migrate >/dev/null
$PY -m webcheck grant-app-role "$(role_of WEBCHECK_APP_DATABASE_URL)" >/dev/null
$PY -m webcheck grant-worker-role "$(role_of WEBCHECK_WORKER_DATABASE_URL)" >/dev/null
$PY -m webcheck vault-keygen --dev "$WEBCHECK_VAULT_KEY_DIR" >/dev/null
chmod 755 "$RUN" "$RUN/vault"; chmod 644 "$RUN"/vault/*.pub
mkdir -p "$RUN/tls" && $PY -c "import sys; sys.path.insert(0, '.'); from tests._tls import make_lab_ca; make_lab_ca('$RUN/tls', days=90)"
chmod 755 "$RUN/tls"; chmod 644 "$RUN/tls/ca.pem"
cp "$RUN/tls/ca.pem" "$OUT/lab-ca.pem"                   # to trust in a browser for the presentation, if wanted
export WEBCHECK_EXTRA_CA_FILE="$RUN/tls/ca.pem" WEBCHECK_SECURE_COOKIES=1
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$RUN"; }; trap cleanup EXIT
# the demo shops are served over HTTPS too, with the same lab CA (final verification pass)
SHOP_TLS=(--tls-cert "$RUN/tls/server.pem" --tls-key "$RUN/tls/server.key")
export WEBCHECK_DEMO_SHOP_TLS="$RUN/tls/server.pem:$RUN/tls/server.key"
$PY demo/demo_app.py --port 8811 "${SHOP_TLS[@]}" >"$RUN/rc.log" 2>&1 & pids+=($!)
WEBCHECK_DEMO_FIXES=all $PY demo/demo_app.py --port 8812 "${SHOP_TLS[@]}" >"$RUN/fixed.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WEBCHECK_APP_DATABASE_URL" WEBCHECK_TLS_CERT="$RUN/tls/server.pem" \
  WEBCHECK_TLS_KEY="$RUN/tls/server.key" $PY app.py >"$OUT/web.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WEBCHECK_WORKER_DATABASE_URL" $PY -m webcheck worker --threads 2 >"$OUT/worker.log" 2>&1 & pids+=($!)
for _ in $(seq 1 30); do
  curl -sf --noproxy 127.0.0.1 --cacert "$RUN/tls/ca.pem" "https://127.0.0.1:$PORT/healthz" >/dev/null && break; sleep 1
done
KEEP_RUNNING=1 $PY demo/presentation.py --webcheck "https://127.0.0.1:$PORT" --ca "$RUN/tls/ca.pem" --out "$OUT" &
pids+=($!)
wait
