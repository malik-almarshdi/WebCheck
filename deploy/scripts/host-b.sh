#!/usr/bin/env bash
# Host B: the independent second host of the image build (docs/HOST_B.md, docs/IMAGE_BUILD.md steps 4 and the
# GitHub handoff). Run it on an ordinary machine that is NOT a GitHub-hosted runner, from a clean clone of the
# repository checked out at the commit you were given. It needs no credentials: Docker Hub pulls are anonymous.
# It never pushes, signs or deploys anything.
#
#   bash deploy/scripts/host-b.sh digests --commit SHA [--out DIR]
#       Phase 1, before GitHub's record stage: preflight, `build-images.sh pin-bases --check` (the documented
#       check), then each of the four base images resolved here and compared with the digest pinned at SHA, their
#       full manifest lists, and for prom/prometheus a second registry (quay.io) compared per platform.
#   bash deploy/scripts/host-b.sh record --commit SHA --github-manifest FILE [--out DIR]
#       Phase 2, after GitHub's record stage: preflight, pin-bases --check again, the independent recording
#       (`build-images.sh record`), and `compare` against GitHub's attested manifest.json.
#   bash deploy/scripts/host-b.sh verify-evidence DIR --commit SHA
#       For the reviewer: checks a returned evidence folder (hashes, commit, host, every result line).
#
# Every phase writes DIR (default ./host-b-<phase>-<UTC time>) with host facts, every command's full output and a
# SHA256SUMS over all of it; send the folder back whole (docs/HOST_B.md, "Sending the evidence back").
# Exit 0 only if every check passed.
set -uo pipefail

die() { echo "host-b: $*" >&2; exit 2; }
# bash 4.4 or later: build-images.sh relies on it (macOS ships 3.2: install Homebrew's bash, docs/HOST_B.md)
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ] || { [ "${BASH_VERSINFO[0]}" -eq 4 ] && [ "${BASH_VERSINFO[1]}" -lt 4 ]; }; then
    die "bash 4.4 or later is required (this is $BASH_VERSION); on macOS: brew install bash coreutils, then run it with that bash"
fi

PHASE=${1:-}; shift || true
COMMIT=""; OUT=""; GH_MANIFEST=""; EVDIR=""
while [ $# -gt 0 ]; do
    case $1 in
        --commit) COMMIT=${2:-}; shift 2 ;;
        --out) OUT=${2:-}; shift 2 ;;
        --github-manifest) GH_MANIFEST=${2:-}; shift 2 ;;
        -*) die "unknown option $1" ;;
        *) if [ "$PHASE" = verify-evidence ] && [ -z "$EVDIR" ]; then EVDIR=$1; shift; else die "unexpected argument $1"; fi ;;
    esac
done
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || die "--commit is required: the full 40-character commit you were given"
case $PHASE in
    digests|record) ;;
    verify-evidence) [ -n "$EVDIR" ] || die "usage: host-b.sh verify-evidence DIR --commit SHA" ;;
    *) die "usage: host-b.sh digests|record|verify-evidence ... (see the header of this file)" ;;
esac
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# ---------------------------------------------------------------- the reviewer's check of a returned folder
if [ "$PHASE" = verify-evidence ]; then
    cd "$EVDIR" || die "cannot enter $EVDIR"
    bad=0
    fail() { echo "FAIL  $*"; bad=1; }
    pass() { echo "OK    $*"; }
    [ -f SHA256SUMS ] || die "no SHA256SUMS in $EVDIR"
    if sha256 -c --quiet SHA256SUMS; then pass "every file matches SHA256SUMS"; else fail "a file does not match SHA256SUMS"; fi
    listed=$(awk '{print $2}' SHA256SUMS | sort | tr '\n' ' ')
    present=$(for f in *; do [ "$f" != SHA256SUMS ] && echo "$f"; done | sort | tr '\n' ' ')
    [ "$listed" = "$present" ] && pass "SHA256SUMS lists exactly the files present" || fail "files and SHA256SUMS differ: [$present] vs [$listed]"
    grep -qx "HEAD: $COMMIT" commit.txt 2>/dev/null && pass "checked out at $COMMIT" || fail "commit.txt does not show HEAD: $COMMIT"
    grep -q '^github_actions: no$' host.txt 2>/dev/null && pass "not a GitHub Actions runner (as reported by the host)" \
        || fail "host.txt does not show github_actions: no"
    phase=$(sed -n 's/^phase: //p' result.txt 2>/dev/null)
    grep -qx "HOST B $phase: PASS" result.txt 2>/dev/null && pass "the run reported PASS ($phase)" || fail "result.txt does not report PASS"
    if [ "$phase" = digests ]; then
        grep -q '^OK: every pinned base digest equals the one this host resolves independently' pin-bases-check.txt \
            && pass "pin-bases --check: OK" || fail "pin-bases --check did not report OK"
        n=$(grep -c '^MATCH ' digests.txt 2>/dev/null || true)
        [ "$n" = 4 ] && ! grep -qv '^MATCH ' digests.txt && pass "all four base images MATCH" || fail "digests.txt: $n MATCH lines, or other lines"
        for img in python:3.12-slim-bookworm nginx:1.30-alpine prom/prometheus:v3.5.0 postgres:16; do
            grep -q "^MATCH  *$img " digests.txt || fail "no MATCH line for $img"
        done
        grep -q '^prometheus corroboration: ' prometheus.txt 2>/dev/null && pass "$(grep '^prometheus corroboration: ' prometheus.txt)" \
            || fail "prometheus.txt has no corroboration line"
    elif [ "$phase" = record ]; then
        grep -q '^OK: the two recordings are identical' compare.txt 2>/dev/null && pass "compare: identical" || fail "compare did not report identical"
    fi
    echo; [ "$bad" = 0 ] && echo "EVIDENCE OK" || echo "EVIDENCE NOT ACCEPTED"
    exit "$bad"
fi

# ---------------------------------------------------------------- phases 1 and 2, on host B
ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || die "run this inside the clone of the repository"
cd "$ROOT" || die "cannot enter $ROOT"
OUT=${OUT:-$(dirname "$ROOT")/host-b-$PHASE-$(date -u +%Y%m%dT%H%M%SZ)}
case "$OUT/" in "$ROOT"/*) die "--out must be outside the clone (the build needs a clean tree)";; esac
mkdir -p "$OUT" && OUT=$(cd "$OUT" && pwd) || die "cannot create $OUT"
[ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty: give a new folder"
exec 3>&1 4>&2
exec > >(tee -a "$OUT/host-b.log") 2>&1
TEE=$!
step() { echo; echo "===== $* ($(date -u +%FT%TZ))"; }
fail=0
BI=("$BASH" deploy/scripts/build-images.sh)

step "host facts"
{
    echo "phase: $PHASE"
    echo "date_utc: $(date -u +%FT%TZ)"
    echo "hostname: $(hostname)"
    echo "os: $(uname -srm)"
    if [ -r /etc/os-release ]; then grep -E '^PRETTY_NAME=' /etc/os-release; fi
    if command -v sw_vers >/dev/null; then echo "macos: $(sw_vers -productVersion)"; fi
    if grep -qi microsoft /proc/version 2>/dev/null; then echo "wsl: yes"; fi
    echo "bash: $BASH_VERSION"
    if [ "${GITHUB_ACTIONS:-}" = true ] || [ -n "${RUNNER_ENVIRONMENT:-}" ] || [ -n "${RUNNER_TEMP:-}" ]; then
        echo "github_actions: yes"; else echo "github_actions: no"; fi
    echo "proxy variables: $(env | grep -ciE '^(https?|all)_proxy=' || true) set"
    docker version --format 'docker: client {{.Client.Version}}, server {{.Server.Version}}, {{.Server.Os}}/{{.Server.Arch}}' 2>&1
    echo "docker context: $(docker context show 2>&1)"
    docker buildx version 2>&1 | sed 's/^/buildx: /'
    echo "git: $(git --version)"; echo "python3: $(python3 --version 2>&1)"
} | tee "$OUT/host.txt"
if grep -q '^github_actions: yes' "$OUT/host.txt"; then
    echo "STOP: this looks like a GitHub Actions runner; host B must be an ordinary host that is not one"; fail=1
fi
if [ "$(grep -o '[0-9]* set' "$OUT/host.txt" | cut -d' ' -f1)" != 0 ]; then
    echo "NOTE: proxy variables are set; Docker Hub is then reached through that proxy. It must be one you trust, not shared with host A."
fi

step "commit"
{
    echo "HEAD: $(git rev-parse HEAD)"
    git log -1 --format='%H %s'
    echo "origin: $(git remote get-url origin 2>/dev/null)"
    echo "status (must be empty):"; git status --porcelain --untracked-files=all
} | tee "$OUT/commit.txt"
[ "$(git rev-parse HEAD)" = "$COMMIT" ] || { echo "STOP: HEAD is $(git rev-parse HEAD), not $COMMIT"; fail=1; }

finish() {
    step "result"
    if [ "$fail" = 0 ]; then r="HOST B $PHASE: PASS"; else r="HOST B $PHASE: FAIL (see above; do not continue)"; fi
    { echo "phase: $PHASE"; echo "$r"; } | tee "$OUT/result.txt"
    exec 1>&3 2>&4 3>&- 4>&-
    wait "$TEE" 2>/dev/null || true
    cd "$OUT" || exit 2
    files=(); for f in *; do [ "$f" != SHA256SUMS ] && files+=("$f"); done
    sha256 "${files[@]}" > SHA256SUMS
    echo "$r"
    echo "evidence: $OUT  (send it back whole, with SHA256SUMS: docs/HOST_B.md)"
    exit "$fail"
}
[ "$fail" = 0 ] || finish

step "build-images.sh preflight"
"${BI[@]}" preflight 2>&1 | tee "$OUT/preflight.txt"; rc=${PIPESTATUS[0]}
echo "exit=$rc" >> "$OUT/preflight.txt"; [ "$rc" = 0 ] || { fail=1; finish; }

step "build-images.sh pin-bases --check (the documented check; includes CI's postgres pin)"
"${BI[@]}" pin-bases --check 2>&1 | tee "$OUT/pin-bases-check.txt"; rc=${PIPESTATUS[0]}
echo "exit=$rc" >> "$OUT/pin-bases-check.txt"; [ "$rc" = 0 ] || fail=1

if [ "$PHASE" = digests ]; then
    step "each base image: resolved on this host, compared with the digest pinned at $COMMIT"
    # the list pin-bases resolves, read from the script at this commit (it must name exactly four images)
    bases_line=$(grep -m1 '^BASES=' deploy/scripts/build-images.sh)
    nginx=$(sed -n 's/^NGINX_BASE="\(.*\)"$/\1/p' deploy/scripts/build-images.sh)
    bases=$(echo "$bases_line" | sed "s/\\\$NGINX_BASE/$nginx/" | grep -o '"[^"]*"' | tr -d '"')
    count=$(echo "$bases" | grep -c .)
    [ "$count" = 4 ] || { echo "STOP: build-images.sh names $count base images, expected 4"; fail=1; }
    : > "$OUT/digests.txt"
    for ref in $bases; do
        rx=${ref//./\\.}
        pinned=$(grep -ho "$rx@sha256:[0-9a-f]\{64\}" deploy/Dockerfile deploy/Dockerfile.worker deploy/docker-compose.prod.yml \
                 | sort -u | cut -d@ -f2)
        got=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest.Digest}}' 2>&1 | tr -d '"')
        if [ "$(echo "$pinned" | grep -c .)" != 1 ]; then
            echo "PINNED?  $ref pinned as [$pinned] (expected exactly one digest)" >> "$OUT/digests.txt"
        elif [ "$got" = "$pinned" ]; then
            echo "MATCH    $ref $got" >> "$OUT/digests.txt"
        else
            echo "MISMATCH $ref pinned $pinned, this host resolves $got" >> "$OUT/digests.txt"
        fi
        docker buildx imagetools inspect "$ref" > "$OUT/inspect-$(echo "$ref" | tr '/:' '__').txt" 2>&1
    done
    cat "$OUT/digests.txt"
    { [ "$(grep -c '^MATCH ' "$OUT/digests.txt")" = 4 ] && ! grep -qv '^MATCH ' "$OUT/digests.txt"; } || fail=1

    step "prom/prometheus: a second registry (quay.io, the Prometheus project's own) compared per platform"
    {
        docker buildx imagetools inspect quay.io/prometheus/prometheus:v3.5.0 > "$OUT/inspect-quay.io_prometheus_prometheus_v3.5.0.txt" 2>&1
        plat() { awk '/^  Name:/{n=$2} /^  Platform:/{print $2, n}' "$1" | sed 's/ [^ ]*@/ /' | sort; }
        hub=$(plat "$OUT/inspect-prom_prometheus_v3.5.0.txt"); quay=$(plat "$OUT/inspect-quay.io_prometheus_prometheus_v3.5.0.txt")
        echo "Docker Hub per-platform digests:"; echo "$hub"
        echo "quay.io per-platform digests:"; echo "$quay"
        if [ -n "$hub" ] && [ "$hub" = "$quay" ]; then
            echo "prometheus corroboration: IDENTICAL per-platform images on Docker Hub and quay.io"
        elif [ -z "$quay" ]; then
            echo "prometheus corroboration: quay.io not reachable or not listing platforms (informational; the Docker Hub check above stands)"
        else
            echo "prometheus corroboration: DIFFERENT per-platform digests on quay.io (informational: the registries can hold separately pushed copies; report it)"
        fi
    } | tee "$OUT/prometheus.txt"
fi

if [ "$PHASE" = record ]; then
    [ -f "$GH_MANIFEST" ] || { echo "STOP: --github-manifest FILE is required (GitHub's attested manifest.json)"; fail=1; finish; }
    cp "$GH_MANIFEST" "$OUT/github-manifest.json"
    REC=$(mktemp -d)
    step "build-images.sh record (the independent recording: builds the worker image here)"
    "${BI[@]}" record "$REC" 2>&1 | tee "$OUT/record.txt"; rc=${PIPESTATUS[0]}
    echo "exit=$rc" >> "$OUT/record.txt"; [ "$rc" = 0 ] || { fail=1; finish; }
    cp "$REC/manifest.json" "$OUT/host-b-manifest.json"
    step "build-images.sh compare (on the host, with the checked-out code)"
    "${BI[@]}" compare "$OUT/github-manifest.json" "$OUT/host-b-manifest.json" 2>&1 | tee "$OUT/compare.txt"; rc=${PIPESTATUS[0]}
    echo "exit=$rc" >> "$OUT/compare.txt"; [ "$rc" = 0 ] || fail=1
    rm -rf -- "${REC:?}"
fi
finish
