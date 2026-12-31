#!/usr/bin/env bash
# WebCheck self-test, end to end, on loopback with synthetic data: starts the benchmark shop (vulnerable :8801,
# fixed :8802), WebCheck (web app :5000 and one scan worker) on an empty local database, then runs
# selftest/run_selftest.py and selftest/score.py. Nothing leaves this machine; nothing is deployed.
#
#   WEBCHECK_DATABASE_URL=postgresql://<owner>:<pw>@127.0.0.1:5432/webcheck_demo_selftest \
#   WEBCHECK_APP_DATABASE_URL=postgresql://webcheck_app:<pw>@127.0.0.1:5432/webcheck_demo_selftest \
#   WEBCHECK_WORKER_DATABASE_URL=postgresql://webcheck_worker:<pw>@127.0.0.1:5432/webcheck_demo_selftest \
#   PLAYWRIGHT_BROWSERS_PATH=... sudo -E selftest/run_selftest.sh [ROUND] [OUT]
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
ROUND="${1:-1}"; OUT="${2:-selftest-output}"
PY="${PYTHON:-python3}"
: "${WEBCHECK_DATABASE_URL:?owner URL of a local webcheck_demo* database}"
export WEBCHECK_OWNER_DATABASE_URL="$WEBCHECK_DATABASE_URL"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
# FR-06: a lab run on loopback with synthetic targets only; on a machine where this script runs as root without
# user namespaces the browser would otherwise be refused (never set this for real targets)
[ "$(id -u)" = 0 ] && export WEBCHECK_BROWSER_ALLOW_HOST_ROOT="${WEBCHECK_BROWSER_ALLOW_HOST_ROOT:-1}"
export NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1
export WEBCHECK_HOST=127.0.0.1 WEBCHECK_PORT=5000 WEBCHECK_ENV=development FLASK_DEBUG=0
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
export WEBCHECK_BROWSER_TESTING=local WEBCHECK_ORG_NAME="WebCheck self-test (synthetic data)"
role_of() { $PY -c "import os, sys; from sqlalchemy.engine import make_url; print(make_url(os.environ[sys.argv[1]]).username)" "$1"; }
$PY -m webcheck migrate >/dev/null
$PY -m webcheck grant-app-role "$(role_of WEBCHECK_APP_DATABASE_URL)" >/dev/null
$PY -m webcheck grant-worker-role "$(role_of WEBCHECK_WORKER_DATABASE_URL)" >/dev/null
$PY -m webcheck vault-keygen --dev "$WEBCHECK_VAULT_KEY_DIR" >/dev/null
chmod 755 "$RUN" "$RUN/vault"; chmod 644 "$RUN"/vault/*.pub
pids=(); cleanup() { kill "${pids[@]}" 2>/dev/null || true; rm -rf "$RUN"; }; trap cleanup EXIT
$PY demo/demo_app.py --port 8801 >"$RUN/vuln.log" 2>&1 & pids+=($!)
WEBCHECK_DEMO_FIXES=all $PY demo/demo_app.py --port 8802 >"$RUN/fixed.log" 2>&1 & pids+=($!)
if [ -f selftest/blind/blind_app.py ]; then      # the independent (blind) benchmark, if present
  export BLIND_PASSWORD="blind-$($PY -c 'import secrets; print(secrets.token_hex(6))')"
  export BLIND_API_TOKEN="blind-api-$($PY -c 'import secrets; print(secrets.token_hex(8))')"
  export WEBCHECK_BLIND_URL=http://127.0.0.1:8803
  # pages an ordinary account must not reach, as the site's own tester would list them (its admin area)
  export WEBCHECK_BLIND_RESTRICTED=/admin/users,/admin/reports
  export WEBCHECK_BLIND_USER="$($PY -c "import json; print(json.load(open('selftest/blind/ground_truth.json'))['credentials']['email'])")"
  $PY selftest/blind/blind_app.py --port 8803 >"$RUN/blind.log" 2>&1 & pids+=($!)
fi
# QA phase: WebCheck serves HTTPS in the lab with a throw-away CA made for this run (never "verify off"): the
# CA is trusted by the scanner and the isolated browser through WEBCHECK_EXTRA_CA_FILE, and cookies are Secure.
# SELFTEST_HTTP=1 keeps the old plain-HTTP lab.
if [ -z "${SELFTEST_HTTP:-}" ]; then
  mkdir -p "$RUN/tls" && $PY -c "import sys; sys.path.insert(0, '.'); from tests._tls import make_lab_ca; make_lab_ca('$RUN/tls', days=90)"
  chmod 755 "$RUN/tls"; chmod 644 "$RUN/tls/ca.pem"
  export WEBCHECK_EXTRA_CA_FILE="$RUN/tls/ca.pem" WEBCHECK_SECURE_COOKIES=1
  export WEBCHECK_SELFTEST_URL=https://127.0.0.1:5000 WEBCHECK_SELFTEST_CA="$RUN/tls/ca.pem"
  TLS=(env WEBCHECK_TLS_CERT="$RUN/tls/server.pem" WEBCHECK_TLS_KEY="$RUN/tls/server.key")
  CURL=(curl -sf --noproxy 127.0.0.1 --cacert "$RUN/tls/ca.pem" https://127.0.0.1:5000/healthz)
else
  TLS=(env); CURL=(curl -sf --noproxy 127.0.0.1 http://127.0.0.1:5000/healthz)
fi
WEBCHECK_DATABASE_URL="$WEBCHECK_APP_DATABASE_URL" "${TLS[@]}" $PY app.py >"$OUT/web-$ROUND.log" 2>&1 & pids+=($!)
WEBCHECK_DATABASE_URL="$WEBCHECK_WORKER_DATABASE_URL" $PY -m webcheck worker --threads 2 >"$OUT/worker-$ROUND.log" 2>&1 & pids+=($!)
for _ in $(seq 1 30); do "${CURL[@]}" >/dev/null && break; sleep 1; done
$PY selftest/run_selftest.py --out "$OUT" --round "$ROUND"
R="$OUT/round$ROUND/results"
$PY selftest/score.py "$R/shop_vulnerable.json,$R/shop_api_vulnerable.json" "$R/shop_fixed.json,$R/shop_api_fixed.json" \
    --out "$OUT/round$ROUND/benchmark-score.json" >/dev/null
if [ -f "$R/blind_app.json" ]; then
  $PY selftest/score_blind.py "$R/blind_app.json,$R/blind_api_app.json" --out "$OUT/round$ROUND/blind-score.json" >/dev/null
fi
if [ -f "$R/juiceshop.json" ]; then              # OWASP Juice Shop (WEBCHECK_JUICESHOP_URL), scored against its ground truth
  $PY selftest/juiceshop/score_juice.py "$R/juiceshop.json" selftest/juiceshop/manual_classification.json \
      > "$OUT/round$ROUND/juiceshop-score.json"
fi
echo "Results in $OUT/round$ROUND (benchmark score: benchmark-score.json)."
if [ -n "${KEEP_RUNNING:-}" ]; then echo "Still running; Ctrl+C stops."; wait; fi
