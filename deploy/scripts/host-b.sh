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
#   bash deploy/scripts/host-b.sh verify-evidence DIR --commit SHA --phase digests|record --sums-sha256 HEX
#       For the reviewer, inside a clone that has SHA: checks a returned evidence folder against the digests pinned
#       AT SHA (read with git, not from the folder), every step's exit code, and the hash of its SHA256SUMS, which
#       the operator posts separately from his GitHub account (docs/HOST_B.md, "Sending the evidence back").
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
COMMIT=""; OUT=""; GH_MANIFEST=""; EVDIR=""; WANT_PHASE=""; WANT_SUMS=""
while [ $# -gt 0 ]; do
    case $1 in
        --commit) COMMIT=${2:-}; shift 2 ;;
        --phase) WANT_PHASE=${2:-}; shift 2 ;;
        --sums-sha256) WANT_SUMS=${2:-}; shift 2 ;;
        --out) OUT=${2:-}; shift 2 ;;
        --github-manifest) GH_MANIFEST=${2:-}; shift 2 ;;
        -*) die "unknown option $1" ;;
        *) if [ "$PHASE" = verify-evidence ] && [ -z "$EVDIR" ]; then EVDIR=$1; shift; else die "unexpected argument $1"; fi ;;
    esac
done
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || die "--commit is required: the full 40-character commit you were given"
case $PHASE in
    digests) ;;
    record) [ -f "$GH_MANIFEST" ] || die "--github-manifest FILE is required (GitHub's attested manifest.json)"
            GH_MANIFEST=$(cd "$(dirname "$GH_MANIFEST")" && pwd)/$(basename "$GH_MANIFEST") ;;
    verify-evidence)
        [ -n "$EVDIR" ] || die "usage: host-b.sh verify-evidence DIR --commit SHA --phase digests|record --sums-sha256 HEX"
        case $WANT_PHASE in digests|record) ;; *) die "--phase digests|record is required: the phase this evidence must show" ;; esac
        [[ $WANT_SUMS =~ ^[0-9a-f]{64}$ ]] || die "--sums-sha256 is required: the SHA256SUMS hash the operator posted on GitHub" ;;
    *) die "usage: host-b.sh digests|record|verify-evidence ... (see the header of this file)" ;;
esac
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# The four base images and their pinned digests, read from the repository AT a commit with git (never from a
# working tree or an evidence folder): the list is build-images.sh's own BASES, so there is no second list to drift.
bases_at() {   # bases_at REV: one image reference per line
    local text bases_line nginx
    text=$(git show "$1:deploy/scripts/build-images.sh") || return 1
    bases_line=$(grep -m1 '^BASES=' <<< "$text")
    nginx=$(sed -n 's/^NGINX_BASE="\(.*\)"$/\1/p' <<< "$text")
    sed "s|\$NGINX_BASE|$nginx|" <<< "$bases_line" | grep -o '"[^"]*"' | tr -d '"'
}
pinned_at() {  # pinned_at REV REF: every distinct digest REF is pinned with in the Dockerfiles and compose file
    local rev=$1 ref=$2 f
    for f in deploy/Dockerfile deploy/Dockerfile.worker deploy/docker-compose.prod.yml; do
        git show "$rev:$f" 2>/dev/null
    done | awk -v ref="$ref@" '{ while ((i = index($0, ref)) > 0) { d = substr($0, i + length(ref), 71)
        if (d ~ /^sha256:[0-9a-f]{64}$/) print d; $0 = substr($0, i + length(ref)) } }' | sort -u
}

# ---------------------------------------------------------------- the reviewer's check of a returned folder
if [ "$PHASE" = verify-evidence ]; then
    git rev-parse -q --verify "$COMMIT^{commit}" >/dev/null 2>&1 \
        || die "run verify-evidence inside a clone that has $COMMIT: the expected digests are read from it with git"
    REPO=$(pwd)
    cd "$EVDIR" || die "cannot enter $EVDIR"
    shopt -s dotglob nullglob                       # hidden files count as files (review GR-03)
    bad=0
    fail() { echo "FAIL  $*"; bad=1; }
    pass() { echo "OK    $*"; }
    [ -f SHA256SUMS ] || die "no SHA256SUMS in $EVDIR"
    got_sums=$(sha256 SHA256SUMS | cut -d' ' -f1)
    [ "$got_sums" = "$WANT_SUMS" ] && pass "SHA256SUMS is the one posted on GitHub ($got_sums)" \
        || fail "SHA256SUMS hashes to $got_sums, not the posted $WANT_SUMS: the folder is not the one the operator reported"
    if sha256 -c --quiet SHA256SUMS; then pass "every file matches SHA256SUMS"; else fail "a file does not match SHA256SUMS"; fi
    listed=$(awk '{ sub(/^[0-9a-f]+ [ *]/, ""); print }' SHA256SUMS | sort | tr '\n' ' ')
    present=$(for f in *; do [ "$f" != SHA256SUMS ] && echo "$f"; done | sort | tr '\n' ' ')
    [ "$listed" = "$present" ] && pass "SHA256SUMS lists exactly the files present" || fail "files and SHA256SUMS differ: [$present] vs [$listed]"
    grep -qx "HEAD: $COMMIT" commit.txt 2>/dev/null && pass "checked out at $COMMIT" || fail "commit.txt does not show HEAD: $COMMIT"
    grep -qx 'github_actions: no' host.txt 2>/dev/null && pass "not a GitHub Actions runner (as reported by the host)" \
        || fail "host.txt does not show github_actions: no"
    # exactly these two lines, for the phase the reviewer asked for (review GR-01)
    if [ "$(cat result.txt 2>/dev/null)" = "$(printf 'phase: %s\nHOST B %s: PASS' "$WANT_PHASE" "$WANT_PHASE")" ]; then
        pass "the run reported PASS for phase $WANT_PHASE"
    else
        fail "result.txt is not exactly 'phase: $WANT_PHASE' / 'HOST B $WANT_PHASE: PASS'"
    fi
    steps=(preflight.txt pin-bases-check.txt)
    [ "$WANT_PHASE" = record ] && steps+=(record.txt compare.txt)
    for f in "${steps[@]}"; do
        [ "$(tail -n 1 "$f" 2>/dev/null)" = "exit=0" ] && pass "$f: exit=0" || fail "$f does not end with exit=0"
    done
    grep -qx 'OK: every pinned base digest equals the one this host resolves independently' pin-bases-check.txt 2>/dev/null \
        && pass "pin-bases --check: OK" || fail "pin-bases --check did not report OK"
    if [ "$WANT_PHASE" = digests ]; then
        # the expected file, line for line, from the commit itself (review GR-02)
        want=""; n=0
        while IFS= read -r ref; do
            [ -n "$ref" ] || continue
            n=$((n + 1))
            pin=$(cd "$REPO" && pinned_at "$COMMIT" "$ref")
            [ "$(grep -c . <<< "$pin")" = 1 ] || fail "$ref is pinned with [$pin] at $COMMIT, not exactly one digest"
            want+="MATCH    $ref $pin"$'\n'
        done < <(cd "$REPO" && bases_at "$COMMIT")
        [ "$n" = 4 ] || fail "build-images.sh at $COMMIT names $n base images, not 4"
        if [ "$(cat digests.txt 2>/dev/null)" = "${want%$'\n'}" ] && [ "$n" = 4 ]; then
            pass "all four base images MATCH the digests pinned at $COMMIT:"; printf '%s' "$want" | sed 's/^/        /'
        else
            fail "digests.txt is not exactly the four MATCH lines for the digests pinned at $COMMIT"
        fi
        grep -q '^prometheus corroboration: ' prometheus.txt 2>/dev/null && pass "$(grep '^prometheus corroboration: ' prometheus.txt)" \
            || fail "prometheus.txt has no corroboration line"
    else
        grep -qx 'OK: the two recordings are identical' compare.txt 2>/dev/null && pass "compare: identical" || fail "compare did not report identical"
        grep -qE '^docker: .*, linux/(amd64|x86_64)$|^platform: linux/amd64 \(emulated\)$' host.txt \
            && pass "built for linux/amd64" || fail "host.txt does not show a linux/amd64 build"
    fi
    echo; [ "$bad" = 0 ] && echo "EVIDENCE OK" || echo "EVIDENCE NOT ACCEPTED"
    exit "$bad"
fi

# ---------------------------------------------------------------- phases 1 and 2, on host B
ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || die "run this inside the clone of the repository"
cd "$ROOT" || die "cannot enter $ROOT"
OUT=${OUT:-$(dirname "$ROOT")/host-b-$PHASE-$(date -u +%Y%m%dT%H%M%SZ)}
case $OUT in /*) ;; *) OUT=$OLDPWD/$OUT ;; esac      # relative to where the command was typed (review GR-14)
case "$OUT/" in "$ROOT"/*) die "--out must be outside the clone (the build needs a clean tree)";; esac
[ ! -e "$OUT" ] || [ -d "$OUT" ] || die "$OUT exists and is not a folder"
[ ! -d "$OUT" ] || [ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty: give a new folder"
mkdir -p "$OUT" && OUT=$(cd "$OUT" && pwd -P) || die "cannot create $OUT"
ROOT_P=$(cd "$ROOT" && pwd -P)
case "$OUT/" in "$ROOT_P"/*) rmdir "$OUT" 2>/dev/null; die "--out must be outside the clone (the build needs a clean tree)";; esac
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
    shopt -s dotglob nullglob
    files=(); for f in *; do [ "$f" != SHA256SUMS ] && files+=("$f"); done
    sha256 "${files[@]}" > SHA256SUMS
    echo "$r"
    echo "evidence: $OUT"
    echo "SHA256SUMS hash: $(sha256 SHA256SUMS | cut -d' ' -f1)"
    echo "  post that hash as a comment on pull request #11 from your own GitHub account, then send the folder"
    echo "  (docs/HOST_B.md, \"Sending the evidence back\")"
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
    # the list pin-bases resolves and the pinned digests, read with git at HEAD (which is $COMMIT, checked above)
    bases=$(bases_at HEAD)
    count=$(echo "$bases" | grep -c .)
    [ "$count" = 4 ] || { echo "STOP: build-images.sh names $count base images, expected 4"; fail=1; }
    : > "$OUT/digests.txt"
    for ref in $bases; do
        pinned=$(pinned_at HEAD "$ref")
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
    cp "$GH_MANIFEST" "$OUT/github-manifest.json"
    # GitHub builds linux/amd64; the recordings compare the machine type and Chromium's files, so host B must build
    # the same platform: natively, or emulated with DOCKER_DEFAULT_PLATFORM=linux/amd64 (review GR-09)
    arch=$(docker version --format '{{.Server.Arch}}' 2>/dev/null)
    if [ "${DOCKER_DEFAULT_PLATFORM:-}" = linux/amd64 ]; then
        echo "platform: linux/amd64 (emulated)" | tee -a "$OUT/host.txt"
    elif [ "$arch" != amd64 ] && [ "$arch" != x86_64 ]; then
        echo "STOP: Docker builds for $arch here; phase 2 needs linux/amd64: export DOCKER_DEFAULT_PLATFORM=linux/amd64 (docs/HOST_B.md)"
        fail=1; finish
    fi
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
