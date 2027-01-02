#!/usr/bin/env bash
# Deploy a reviewed WebCheck release to Kubernetes, verify it, and roll back automatically if it is not healthy
# (docs/DEPLOYMENT.md, "Deploying and rolling back"). Provider-neutral: it uses the current kubectl context, which
# the caller sets up (in CI: .github/workflows/deploy.yml, with short-lived credentials). Run check-release.sh first.
#
#   deploy/scripts/deploy-k8s.sh --web-image REG/webcheck-web@sha256:... --worker-image REG/webcheck-worker@sha256:... \
#       --url https://webcheck.example.com --token-file monitoring_token --expect-version 2.0.0 \
#       [--browser] [--ca-file CA.pem] [--namespace webcheck] [--timeout 300s] [--record-dir DIR]
#
# Steps, and what happens when one fails:
#   1. images must be pinned by digest (tags are refused). Each Deployment's current images and REVISION are
#      recorded, and the version now running is read from /healthz/details (through a port-forward);
#   2. the migration Job runs with the new web image, as the owner role (migrate + verify-db). If it fails, nothing
#      else is changed: the old pods keep running on a schema that migrations only extend (docs/UPGRADE.md);
#   3. the Deployments get the new images (web and worker; with --browser, the browser workers too);
#   4. each rollout must finish within --timeout;
#   5. deploy/scripts/verify-deployment.py checks the public URL, and /healthz/details through the port-forward;
#   6. if 3, 4 or 5 fails: every Deployment touched goes back to exactly the revision recorded in step 1
#      (`kubectl rollout undo --to-revision`: a Deployment whose template did not change stays where it was, never
#      one release further back), the rollback is waited for and verified against the version recorded in step 1.
#      The script then exits 1 ("rolled back") or 3 ("rollback failed": page the on-call). The schema is NOT
#      downgraded: the previous code runs on the newer schema (docs/UPGRADE.md, "Rollback").
# Exit: 0 deployed and verified; 1 failed and rolled back (or stopped before any change); 2 bad arguments;
#       3 rollback failed or could not be verified.
set -euo pipefail

KUBECTL=${KUBECTL:-kubectl}
PY=${PY:-python3}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERIFY=${VERIFY:-"$PY $ROOT/deploy/scripts/verify-deployment.py"}
NS=webcheck; BNS=webcheck-browser; TIMEOUT=300s; BROWSER=0; CA=(); RECORD=""; PF_PORT=${PF_PORT:-18000}
WEB=""; WORKER=""; URL=""; TOKEN=""; VERSION=""

die() { echo "deploy-k8s: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
    case $1 in
        --web-image) WEB=$2; shift 2 ;;
        --worker-image) WORKER=$2; shift 2 ;;
        --url) URL=$2; shift 2 ;;
        --token-file) TOKEN=$2; shift 2 ;;
        --expect-version) VERSION=$2; shift 2 ;;
        --ca-file) CA=(--ca-file "$2"); shift 2 ;;
        --namespace) NS=$2; shift 2 ;;
        --timeout) TIMEOUT=$2; shift 2 ;;
        --browser) BROWSER=1; shift ;;
        --record-dir) RECORD=$2; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
{ [ -n "$WEB" ] && [ -n "$WORKER" ] && [ -n "$URL" ] && [ -n "$TOKEN" ] && [ -n "$VERSION" ]; } \
    || die "--web-image, --worker-image, --url, --token-file and --expect-version are required"
for img in "$WEB" "$WORKER"; do
    [[ $img =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] \
        || die "image not pinned by digest (registry/name@sha256:<64 hex>): $img"
done
[ -r "$TOKEN" ] || die "cannot read the monitoring token file: $TOKEN"
RECORD=${RECORD:-deploy-record-$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$RECORD"; LOG="$RECORD/deploy.log"
exec > >(tee -a "$LOG") 2>&1
step() { echo; echo "== $* ($(date -u +%FT%TZ))"; }

# the Deployments this release changes: "namespace deployment container=image ..."
TARGETS=("$NS webcheck-web web=$WEB" "$NS webcheck-worker worker=$WORKER vault-keys=$WORKER")
if [ "$BROWSER" = 1 ]; then TARGETS+=("$BNS webcheck-browser-worker worker=$WORKER vault-keys=$WORKER"); fi

# ---- the port-forward to the web Service, for /healthz/details (hidden from the public side by the proxy)
PF=""
stop_pf() { if [ -n "$PF" ]; then kill "$PF" 2>/dev/null || true; fi; PF=""; }
trap stop_pf EXIT
start_pf() {
    stop_pf
    $KUBECTL -n "$NS" port-forward svc/webcheck-web "$PF_PORT:8000" >> "$RECORD/port-forward.log" 2>&1 & PF=$!
    "$PY" -c 'import socket, sys, time
for _ in range(80):
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close(); sys.exit(0)
    except OSError:
        time.sleep(0.25)
sys.exit(1)' "$PF_PORT" || { echo "port-forward to svc/webcheck-web did not open" >&2; stop_pf; return 1; }
}
running_version() {   # the version /healthz/details reports now, or "" if it cannot be read (stdout: the version only)
    start_pf > /dev/null || { echo ""; return 0; }
    "$PY" -c 'import json, sys, urllib.request
req = urllib.request.Request(f"http://127.0.0.1:{sys.argv[1]}/healthz/details",
                             headers={"Authorization": "Bearer " + open(sys.argv[2]).read().strip()})
try:
    print(json.load(urllib.request.urlopen(req, timeout=10)).get("version") or "")
except Exception:
    print("")' "$PF_PORT" "$TOKEN"
    stop_pf
}
verify() {   # verify REPORT EXPECTED_VERSION ("" = any version)
    local report=$1 want=$2 args=() rc=0
    if [ -n "$want" ]; then args=(--expect-version "$want"); fi
    start_pf || return 1
    # shellcheck disable=SC2086  # VERIFY is a command line
    $VERIFY "$URL" "${CA[@]}" --monitoring-token-file "$TOKEN" --details-url "http://127.0.0.1:$PF_PORT" \
        "${args[@]}" --report "$report" || rc=$?
    stop_pf
    return "$rc"
}

step "1. context, current images and revisions, running version"
echo "context: $($KUBECTL config current-context 2>/dev/null || echo unknown)"
declare -A REV=()
for t in "${TARGETS[@]}"; do
    read -r ns dep _ <<<"$t"
    rev=$($KUBECTL -n "$ns" get deployment "$dep" -o 'jsonpath={.metadata.annotations.deployment\.kubernetes\.io/revision}') \
        || die "cannot read deployment $ns/$dep"
    [[ $rev =~ ^[0-9]+$ ]] || die "deployment $ns/$dep has no revision ('$rev')"
    REV["$ns/$dep"]=$rev
    echo "$ns/$dep revision $rev: $($KUBECTL -n "$ns" get deployment "$dep" -o 'jsonpath={range .spec.template.spec.initContainers[*]}{.name}={.image} {end}{range .spec.template.spec.containers[*]}{.name}={.image} {end}')" \
        >> "$RECORD/previous-images.txt"
done
cat "$RECORD/previous-images.txt"
PREVIOUS_VERSION=$(running_version)
echo "running version: ${PREVIOUS_VERSION:-unknown}" | tee "$RECORD/previous-version.txt"

step "2. migration Job (owner role) with $WEB"
JOB="webcheck-migrate-${WEB##*sha256:}"; JOB=${JOB:0:29}
$KUBECTL -n "$NS" delete job "$JOB" --ignore-not-found --wait=true
sed -e "s|^  name: webcheck-migrate$|  name: $JOB|" -e "s|^\( *\)image: .*|\1image: $WEB|" "$ROOT/deploy/k8s/migrate-job.yaml" \
    | $KUBECTL -n "$NS" apply -f -
if ! $KUBECTL -n "$NS" wait --for=condition=complete "job/$JOB" --timeout="$TIMEOUT"; then
    $KUBECTL -n "$NS" logs "job/$JOB" --tail=200 > "$RECORD/migrate.log" 2>&1 || true
    echo "RESULT: migration failed; no Deployment was changed (log: $RECORD/migrate.log)" | tee "$RECORD/result.txt"
    exit 1
fi
$KUBECTL -n "$NS" logs "job/$JOB" --tail=200 > "$RECORD/migrate.log" 2>&1 || true

touched=()
rollback() {
    local why=$1 rc=0
    step "6. ROLLBACK ($why)"
    for t in "${touched[@]}"; do
        read -r ns dep _ <<<"$t"
        echo "$ns/$dep -> revision ${REV[$ns/$dep]}"
        $KUBECTL -n "$ns" rollout undo "deployment/$dep" --to-revision="${REV[$ns/$dep]}" || rc=3
    done
    for t in "${touched[@]}"; do
        read -r ns dep _ <<<"$t"
        $KUBECTL -n "$ns" rollout status "deployment/$dep" --timeout="$TIMEOUT" || rc=3
    done
    if [ "$rc" = 0 ] && verify "$RECORD/verify-after-rollback.json" "$PREVIOUS_VERSION"; then
        echo "RESULT: $why; rolled back to the recorded revisions and verified (version ${PREVIOUS_VERSION:-not known}; the schema stays at the new version)" \
            | tee "$RECORD/result.txt"
        exit 1
    fi
    echo "RESULT: $why; ROLLBACK FAILED OR NOT VERIFIED: page the on-call (docs/INCIDENT_RESPONSE.md)" | tee "$RECORD/result.txt"
    exit 3
}

step "3. new images"
for t in "${TARGETS[@]}"; do
    read -r ns dep sets <<<"$t"
    touched+=("$t")                    # before any change: a half-applied step is rolled back too
    $KUBECTL -n "$ns" annotate "deployment/$dep" --overwrite \
        "kubernetes.io/change-cause=webcheck $VERSION ${WEB##*@} by ${GITHUB_ACTOR:-$(id -un)}" \
        || rollback "annotating $ns/$dep failed"
    # shellcheck disable=SC2086  # $sets is "container=image ..."
    $KUBECTL -n "$ns" set image "deployment/$dep" $sets || rollback "setting the image of $ns/$dep failed"
done

step "4. rollouts (timeout $TIMEOUT each)"
for t in "${touched[@]}"; do
    read -r ns dep _ <<<"$t"
    $KUBECTL -n "$ns" rollout status "deployment/$dep" --timeout="$TIMEOUT" || rollback "the rollout of $ns/$dep did not finish"
done

step "5. verification"
verify "$RECORD/verify.json" "$VERSION" || rollback "the deployment did not pass verification"
echo "RESULT: deployed $VERSION ($WEB, $WORKER) and verified" | tee "$RECORD/result.txt"
