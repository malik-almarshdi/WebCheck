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
umask 077
cd "$(dirname "$0")/.."
: "${WEBCHECK_DATABASE_URL:?owner URL of an empty or WebCheck database}"
export WEBCHECK_APP_DATABASE_URL="${WEBCHECK_APP_DATABASE_URL:-$WEBCHECK_DATABASE_URL}"
export WEBCHECK_WORKER_DATABASE_URL="${WEBCHECK_WORKER_DATABASE_URL:-$WEBCHECK_DATABASE_URL}"
PY="${PYTHON:-python3}"

# Review UI-05/06: loopback only, a demo database only, no proxy, no debugger, never a production setting
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1
export WEBCHECK_HOST=127.0.0.1 WEBCHECK_PORT=5000 WEBCHECK_ENV=development FLASK_DEBUG=0 WEBCHECK_DEBUG=0
$PY - <<'PYCHECK'
import os, sys
from sqlalchemy.engine import make_url
for key in ("WEBCHECK_DATABASE_URL", "WEBCHECK_APP_DATABASE_URL", "WEBCHECK_WORKER_DATABASE_URL"):
    u = make_url(os.environ[key])
    if u.query:                           # review UI-09: query parameters (host=, dbname=, service=) override these
        sys.exit(f"{key}: query parameters are not accepted in the demo")
    if (u.host or "localhost") not in ("127.0.0.1", "localhost", "::1") or not (u.database or "").startswith("webcheck_demo"):
        sys.exit(f"{key}: the demo runs only on a local database named webcheck_demo* (got {u.host}/{u.database})")
PYCHECK
role_of() { $PY -c "import os, sys; from sqlalchemy.engine import make_url; print(make_url(os.environ[sys.argv[1]]).username)" "$1"; }
# the web app and the demo shop do not need root: only the worker does (it drops to wcbrowser per run)
AS_USER=()
if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then AS_USER=(sudo -E -u "$SUDO_USER"); fi
OUT="${DEMO_OUT:-demo-output}"
RUN="$(mktemp -d)"
mkdir -p "$OUT"

export WEBCHECK_DEMO_PASSWORD="demo-$($PY -c 'import secrets; print(secrets.token_hex(6))')"
export WEBCHECK_SECRET_KEY="$($PY -c 'import secrets; print(secrets.token_hex(32))')"
export WEBCHECK_DEV_ALLOW_HOSTS=127.0.0.1 WEBCHECK_EMBEDDED_WORKERS=0 WEBCHECK_VAULT_KEY_DIR="$RUN/vault"
export WEBCHECK_BROWSER_TESTING="${WEBCHECK_BROWSER_TESTING:-local}" WEBCHECK_ORG_NAME="${WEBCHECK_ORG_NAME:-Demo (synthetic data)}"

echo "== schema and roles"
$PY -m webcheck migrate
if [ "$WEBCHECK_APP_DATABASE_URL" != "$WEBCHECK_DATABASE_URL" ]; then
  $PY -m webcheck grant-app-role "$(role_of WEBCHECK_APP_DATABASE_URL)"
  $PY -m webcheck grant-worker-role "$(role_of WEBCHECK_WORKER_DATABASE_URL)"
fi
$PY -m webcheck vault-keygen --dev "$WEBCHECK_VAULT_KEY_DIR" >/dev/null

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$RUN"; }
trap cleanup EXIT

echo "== demo shop, web app, worker"
chmod 755 "$RUN" "$RUN/vault"; chmod 644 "$RUN"/vault/*.pub      # private keys stay 0600 (worker only)
${AS_USER[@]+"${AS_USER[@]}"} $PY demo/demo_app.py --port 8800 >"$RUN/demo.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WEBCHECK_APP_DATABASE_URL" ${AS_USER[@]+"${AS_USER[@]}"} $PY app.py >"$RUN/web.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WEBCHECK_WORKER_DATABASE_URL" $PY -m webcheck worker --threads 1 >"$RUN/worker.log" 2>&1 & pids+=($!)
for _ in $(seq 1 30); do curl -sf --noproxy '*' http://127.0.0.1:5000/healthz >/dev/null && break; sleep 1; done

echo "== workflow"
$PY demo/walkthrough.py --webcheck http://127.0.0.1:5000 --demo http://127.0.0.1:8800 --out "$OUT"

echo
echo "Open http://127.0.0.1:5000 and sign in with the account in $OUT/account.txt."
echo "Press Ctrl+C to stop everything."
wait
