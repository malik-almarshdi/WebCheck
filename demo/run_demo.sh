#!/usr/bin/env bash
# One-command local demonstration: synthetic demo shop + WebCheck web app + one scan worker, then the full
# workflow (demo/walkthrough.py). Loopback only, development keys, synthetic data. Nothing is deployed.
#
#   WEBCHECK_DATABASE_URL=postgresql://<owner>:<pw>@127.0.0.1:5432/webcheck_demo \
#   WEBCHECK_APP_DATABASE_URL=postgresql://webcheck_app:<pw>@127.0.0.1:5432/webcheck_demo \
#   WEBCHECK_WORKER_DATABASE_URL=postgresql://webcheck_worker:<pw>@127.0.0.1:5432/webcheck_demo \
#   sudo -E demo/run_demo.sh            # root only for the isolated browser (it drops to "wcbrowser")
#
# Needs: PostgreSQL with the owner, app and worker roles (docs/OPERATIONS.md §1), Python with the requirements,
# Playwright Chromium (PLAYWRIGHT_BROWSERS_PATH) and, for browser checks, root + util-linux + the wcbrowser user.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${WEBCHECK_DATABASE_URL:?owner URL of an empty or WebCheck database}"
APP_URL="${WEBCHECK_APP_DATABASE_URL:-$WEBCHECK_DATABASE_URL}"
WORKER_URL="${WEBCHECK_WORKER_DATABASE_URL:-$WEBCHECK_DATABASE_URL}"
PY="${PYTHON:-python3}"
OUT="${DEMO_OUT:-demo-output}"
RUN="$(mktemp -d)"
mkdir -p "$OUT"

export WEBCHECK_DEMO_PASSWORD="demo-$($PY -c 'import secrets; print(secrets.token_hex(6))')"
export WEBCHECK_SECRET_KEY="$($PY -c 'import secrets; print(secrets.token_hex(32))')"
export WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1 WEBCHECK_EMBEDDED_WORKERS=0 WEBCHECK_VAULT_KEY_DIR="$RUN/vault"
export WEBCHECK_BROWSER_TESTING="${WEBCHECK_BROWSER_TESTING:-local}" WEBCHECK_ORG_NAME="${WEBCHECK_ORG_NAME:-Demo (synthetic data)}"

echo "== schema and roles"
$PY -m webcheck migrate
if [ "$APP_URL" != "$WEBCHECK_DATABASE_URL" ]; then
  $PY -m webcheck grant-app-role "$($PY -c "from sqlalchemy.engine import make_url; print(make_url('$APP_URL').username)")"
  $PY -m webcheck grant-worker-role "$($PY -c "from sqlalchemy.engine import make_url; print(make_url('$WORKER_URL').username)")"
fi
$PY -m webcheck vault-keygen --dev "$WEBCHECK_VAULT_KEY_DIR" >/dev/null

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$RUN"; }
trap cleanup EXIT

echo "== demo shop, web app, worker"
$PY demo/demo_app.py --port 8800 >"$RUN/demo.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$APP_URL" $PY app.py >"$RUN/web.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WORKER_URL" $PY -m webcheck worker --threads 1 >"$RUN/worker.log" 2>&1 & pids+=($!)
for _ in $(seq 1 30); do curl -sf http://127.0.0.1:5000/healthz >/dev/null && break; sleep 1; done

echo "== workflow"
$PY demo/walkthrough.py --webcheck http://127.0.0.1:5000 --demo http://127.0.0.1:8800 \
    --demo-password "$WEBCHECK_DEMO_PASSWORD" --out "$OUT"

echo
echo "Open http://127.0.0.1:5000 and sign in with the account in $OUT/account.txt."
echo "Press Ctrl+C to stop everything."
wait
