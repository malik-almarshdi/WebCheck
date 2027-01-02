#!/usr/bin/env bash
# Build and verify WebCheck's container images, and record the reviewed browser manifest (SEC-06, independent
# review FR-07). The procedure, what each step proves and what to commit: docs/IMAGE_BUILD.md.
#
#   deploy/scripts/build-images.sh [--dry-run] STEP [ARGS]
#
# Steps, in order (each stops with a non-zero status on the first failure):
#   preflight                      tools, a clean tree, the locked Playwright version
#   pin-bases [--write|--check]    resolve the base images' digests; --write replaces the all-zero placeholders;
#                                  --check (host B) fails unless every pinned digest equals the resolved one
#   record OUTDIR                  a recording build of the worker (--no-cache --pull); writes OUTDIR/manifest.json,
#                                  OUTDIR/summary.txt and checks it against the locked Playwright (check-expected)
#   compare FIRST SECOND           two recordings from independent builds must be identical (run on either host)
#   adopt MANIFEST                 copy a compared manifest to deploy/browser/browser-manifest.json (then commit it)
#   build                          the production images (--no-cache --pull), worker pinned to the committed manifest
#   verify                         checks on the built images, incl. a tampered manifest that must fail the build
#   record-evidence OUTFILE        everything a reviewer needs, as one Markdown file to commit
#
# Nothing is pushed or deployed. Images: webcheck-web:$VERSION, webcheck-worker:$VERSION (override with
# WEB_IMAGE / WORKER_IMAGE). Needs Docker 24+ with buildx, git, sha256sum, and direct network access to Docker Hub,
# PyPI (wheels, hash-checked) and Playwright's browser download host: an external build host, not the Claude
# workspace, whose proxy rejects the Docker Hub hosts with HTTP 403 (docs/IMAGE_BUILD.md).
set -euo pipefail
cd "$(dirname "$0")/../.."

DRY=0
if [ "${1:-}" = "--dry-run" ]; then DRY=1; shift; fi
STEP=${1:-}
[ -n "$STEP" ] || { sed -n '2,22p' "$0"; exit 2; }
shift

VERSION=${VERSION:-$(python3 -c "import re;print(re.search(r'\"([^\"]+)\"', open('version.py').read()).group(1))" 2>/dev/null || echo 2.0.0a3)}
WEB_IMAGE=${WEB_IMAGE:-webcheck-web:$VERSION}
WORKER_IMAGE=${WORKER_IMAGE:-webcheck-worker:$VERSION}
RECORD_IMAGE=${RECORD_IMAGE:-webcheck-worker:record-unpinned}
MANIFEST=deploy/browser/browser-manifest.json
ZERO=sha256:0000000000000000000000000000000000000000000000000000000000000000
# base images, as written in the Dockerfiles and the compose file
# the proxy image (the nginx.org stable line; verify runs nginx -t in it): one place, used by BASES and verify
NGINX_BASE="nginx:1.30-alpine"
BASES=("python:3.12-slim-bookworm" "$NGINX_BASE" "prom/prometheus:v3.5.0" "postgres:16")
BASE_FILES=(deploy/Dockerfile deploy/Dockerfile.worker deploy/docker-compose.prod.yml)
# pin-bases --check also reads CI, which pins postgres:16 too (review SR-10)
CHECK_FILES=("${BASE_FILES[@]}" .github/workflows/ci.yml)
# the directories .dockerignore sends into the build context (keep in step with it)
CONTEXT_DIRS=(webcheck scanner reporting migrations templates static deploy/healthcheck deploy/browser)

run() {   # every command that touches Docker or the tree goes through here, so --dry-run shows the procedure
    if [ "$DRY" = 1 ]; then printf '+'; printf ' %q' "$@"; printf '\n'; else "$@"; fi
}
die() { echo "ERROR: $*" >&2; exit 1; }
ok() { echo "OK: $*"; }
vcs_args() {
    printf '%s\n' --build-arg "VERSION=$VERSION" --build-arg "VCS_REF=$(git rev-parse HEAD)" \
        --build-arg "BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

clean_tree() {   # review IR-03: tracked AND untracked files; the image must be exactly the labelled revision
    local dirty
    dirty=$(git status --porcelain --untracked-files=all)
    if [ -n "$dirty" ]; then
        printf '%s\n' "$dirty" | head -20 >&2
        die "the working tree is not clean (changes or untracked files above): commit them, or keep outputs such as recordings outside the tree"
    fi
    # review IR-11: files that .gitignore hides (build/, venv/, *.egg-info ...) but .dockerignore lets into the
    # build context; Python caches are excluded by .dockerignore and so do not count
    dirty=$(git status --porcelain --ignored=matching --untracked-files=all -- "${CONTEXT_DIRS[@]}" \
        | sed -n 's/^!! //p' | grep -Ev '(^|/)__pycache__(/|$)|\.pyc$' || true)
    if [ -n "$dirty" ]; then
        printf '%s\n' "$dirty" | head -20 >&2
        die "ignored files above are inside the build context: remove them (they would end up in the images)"
    fi
}

host_pin() {   # review IR-02: compare on the host, with the checked-out code, not inside an image being checked
    python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from webcheck.browser.pin import cli; sys.exit(cli(sys.argv[2:]))' \
        "$PWD" "$@"
}

preflight() {
    command -v git >/dev/null || die "git is required"
    command -v sha256sum >/dev/null || die "sha256sum is required"
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null || die "python3 3.9 or later is required on the host"
    if [ "$DRY" = 0 ]; then
        command -v docker >/dev/null || die "docker is required"
        docker buildx version >/dev/null 2>&1 || die "docker buildx is required (Docker 24+)"
        docker version --format 'Docker client {{.Client.Version}}, server {{.Server.Version}}'
    fi
    clean_tree
    local pw
    pw=$(sed -n 's/^playwright==\([0-9][^ \\]*\).*/\1/p' requirements-worker-lock.txt)
    [ -n "$pw" ] || die "requirements-worker-lock.txt pins no playwright version"
    echo "revision $(git rev-parse HEAD), version $VERSION, Playwright $pw (requirements-worker-lock.txt)"
    ok "preflight"
}

digest_of() {   # the multi-platform index digest of an image reference
    docker buildx imagetools inspect "$1" --format '{{json .Manifest.Digest}}' | tr -d '"'
}

pin_bases() {
    local write=0 check=0 mismatch=0
    case "${1:-}" in
        --write) write=1 ;;
        --check) check=1 ;;    # host B: resolve independently; every pinned digest must equal upstream
        "") ;;
        *) die "usage: pin-bases [--write | --check]" ;;
    esac
    local ref rx d current
    for ref in "${BASES[@]}"; do
        rx=${ref//./\\.}        # the tag as a pattern: its dots are literal (a look-alike tag is not this image)
        if [ "$DRY" = 1 ]; then d="sha256:<digest of $ref>"; else d=$(digest_of "$ref"); fi
        [[ $d =~ ^sha256:[0-9a-f]{64}$ ]] || [ "$DRY" = 1 ] || die "no digest for $ref (got '$d')"
        current=$({ grep -ho "$rx@sha256:[0-9a-f]\{64\}" "${BASE_FILES[@]}" || true; } | sort -u | tr '\n' ' ')
        echo "$ref -> $d   (in the files: ${current:-not used})"
        if [ "$check" = 1 ] && [ "$DRY" = 0 ]; then
            local all unpinned
            # (comments ignored: a stale digest in a comment is not a pin, review SR-20)
            all=$(for f in "${CHECK_FILES[@]}"; do sed -e 's/[[:space:]]#.*$//' -e 's/^[[:space:]]*#.*$//' "$f"; done \
                | { grep -o "$rx@sha256:[0-9a-f]\{64\}" || true; } | sort -u | tr '\n' ' ')
            # review SR-10: every use outside comments must carry a digest; a bare tag would build from whatever
            # the tag points at
            # (review SR-14: comments are cut off first, whole-line or trailing, and then every occurrence on the
            # line is looked at, so a pinned copy elsewhere on the same line does not hide a bare one)
            unpinned=$(for f in "${CHECK_FILES[@]}"; do
                sed -e 's/[[:space:]]#.*$//' -e 's/^[[:space:]]*#.*$//' "$f" | { grep -n "$rx" || true; } | while IFS= read -r l; do
                    bare=$(grep -o "${rx}[^[:space:]\"',]*" <<<"${l#*:}" | grep -vxE "$rx@sha256:[0-9a-f]{64}" || true)
                    [ -z "$bare" ] || echo "$f:$l"
                done
            done)
            if [ "$all" != "$ref@$d " ]; then
                echo "  MISMATCH: the files pin ${all:-nothing}; this host resolves $ref@$d" >&2
                mismatch=1
            fi
            if [ -n "$unpinned" ]; then
                printf '  UNPINNED: %s\n' "$unpinned" >&2
                mismatch=1
            fi
        fi
        if [ "$write" = 1 ] && [ "$DRY" = 0 ]; then
            # only the all-zero placeholders are replaced; a pinned digest that differs is reported, not changed
            sed -i "s|$rx@$ZERO|$ref@$d|g" "${BASE_FILES[@]}"
            if [ -n "$current" ] && ! grep -qF "$ref@$d" <<<"$current" && ! grep -qF "$ref@$ZERO" <<<"$current"; then
                echo "  NOTE: $ref is pinned to another digest in the files; review the upstream change before updating it"
            fi
        fi
    done
    if [ "$check" = 1 ] && [ "$DRY" = 0 ]; then
        [ "$mismatch" = 0 ] || die "base digests differ from what this host resolves: stop and find out why (docs/IMAGE_BUILD.md, step 4)"
        ok "every pinned base digest equals the one this host resolves independently"
    fi
    if [ "$write" = 1 ] && [ "$DRY" = 0 ]; then
        git --no-pager diff --stat -- "${BASE_FILES[@]}"
        if grep -n "$ZERO" "${BASE_FILES[@]}"; then die "all-zero placeholders remain"; fi
        ok "base digests written: review the diff, then commit it"
    fi
}

no_placeholders() {
    if grep -n "$ZERO" "${BASE_FILES[@]}" >&2; then
        die "placeholder digests remain: run 'pin-bases --write', review and commit first"
    fi
}

record() {
    local out=${1:?usage: record OUTDIR}
    no_placeholders
    clean_tree
    run mkdir -p "$out"
    # shellcheck disable=SC2046
    run docker build --no-cache --pull -f deploy/Dockerfile.worker --build-arg RECORD_BROWSER_MANIFEST=1 \
        $(vcs_args) -t "$RECORD_IMAGE" .
    # (values are passed as arguments, never pasted into the command text: review IR-06)
    run bash -c 'docker run --rm --entrypoint cat "$1" /etc/webcheck/browser-manifest.json > "$2/manifest.json"' \
        bash "$RECORD_IMAGE" "$out"
    # the recorded build is the one the hash-locked Playwright in the image expects (it needs that Playwright, so it
    # runs in the image; the independent check is the host-side compare of two builds)
    run bash -c 'set -o pipefail; docker run --rm --read-only --network none -v "$2/requirements-worker-lock.txt:/lock.txt:ro" \
        --entrypoint python "$1" -m webcheck browser-manifest check-expected /etc/webcheck/browser-manifest.json \
        --lock /lock.txt | tee "$3/summary.txt"' bash "$RECORD_IMAGE" "$PWD" "$out"
    grep -q "^OK: the manifest records the Playwright pinned" "$out/summary.txt" 2>/dev/null || [ "$DRY" = 1 ] \
        || die "the recorded build is not the one the locked Playwright expects (see $out/summary.txt)"
    run bash -c '{ hostname; docker version --format "{{.Server.Version}}"; date -u +%Y-%m-%dT%H:%M:%SZ; git rev-parse HEAD; } > "$1/host.txt"' \
        bash "$out"
    ok "recorded $out/manifest.json: copy it to the second host (or keep it here) and compare"
}

compare_step() {
    local a=${1:?usage: compare FIRST SECOND} b=${2:?usage: compare FIRST SECOND}
    [ "$DRY" = 1 ] || { [ -f "$a" ] && [ -f "$b" ]; } || die "both recordings must exist: $a, $b"
    run host_pin compare "$a" "$b"      # prints each recording's content SHA-256 (the file hashes differ by date)
    ok "the two recordings are identical (compared on this host, with the checked-out code)"
}

adopt() {
    local m=${1:?usage: adopt MANIFEST}
    run install -m 0644 "$m" "$MANIFEST"
    ok "$MANIFEST written: commit it locally (do not push yet) before building (docs/IMAGE_BUILD.md, step 5)"
}

build() {
    no_placeholders
    [ -f "$MANIFEST" ] || die "$MANIFEST is missing: record, compare and adopt it first"
    git ls-files --error-unmatch "$MANIFEST" >/dev/null 2>&1 || [ "$DRY" = 1 ] \
        || die "$MANIFEST is not committed: commit it (step 5) so the images carry the revision that contains it"
    clean_tree
    # shellcheck disable=SC2046
    run docker build --no-cache --pull -f deploy/Dockerfile $(vcs_args) -t "$WEB_IMAGE" .
    # shellcheck disable=SC2046
    run docker build --no-cache --pull -f deploy/Dockerfile.worker $(vcs_args) -t "$WORKER_IMAGE" .
    ok "built $WEB_IMAGE and $WORKER_IMAGE"
}

expect_fail() {   # expect_fail DESCRIPTION REASON COMMAND...: the command must fail, and its output must name REASON
    local what=$1 reason=$2; shift 2   # (a failure for any other reason, a network error say, proves nothing)
    if [ "$DRY" = 1 ]; then printf '+ (must fail with "%s": %s)' "$reason" "$what"; printf ' %q' "$@"; printf '\n'; return; fi
    local log; log=$(mktemp)
    if "$@" >"$log" 2>&1; then
        cat "$log" >&2
        die "$what: succeeded, but must fail"
    fi
    grep -q -- "$reason" "$log" || { tail -20 "$log" >&2; die "$what failed, but not because of: $reason"; }
    ok "$what fails, as it must ($reason)"
}

inspect() { docker image inspect "$1" --format "$2"; }

verify() {
    clean_tree
    local rev; rev=$(git rev-parse HEAD)
    if [ "$DRY" = 0 ]; then
        [ "$(inspect "$WEB_IMAGE" '{{.Config.User}}')" = "10001:10001" ] || die "$WEB_IMAGE does not run as 10001"
        [ "$(inspect "$WORKER_IMAGE" '{{.Config.User}}')" = "10002:10002" ] || die "$WORKER_IMAGE does not run as 10002"
        for img in "$WEB_IMAGE" "$WORKER_IMAGE"; do
            [ "$(inspect "$img" '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$rev" ] \
                || die "$img is not labelled with revision $rev"
            inspect "$img" '{{index .Config.Labels "org.opencontainers.image.base.name"}}' | grep -q "@sha256:" \
                || die "$img's base is not pinned by digest"
            inspect "$img" '{{index .Config.Labels "org.opencontainers.image.base.name"}}' | grep -qv "$ZERO" \
                || die "$img was built from the placeholder digest"
        done
        ok "users, revision labels and base digests"
    fi
    for img in "$WEB_IMAGE" "$WORKER_IMAGE"; do
        expect_fail "pip in $img" "No module named pip" docker run --rm --read-only --network none --entrypoint python "$img" -m pip --version
        # importing app.py would build the app (it needs production settings); the packages import alone
        run docker run --rm --read-only --tmpfs /tmp --network none --entrypoint python "$img" \
            -c "import config, jobs, webcheck, scanner, reporting, gunicorn; print('imports ok')"
    done
    # worker: the committed manifest is the one inside, it verifies, it is the locked build, and it is not a
    # recording image
    run bash -c 'set -o pipefail; docker run --rm --entrypoint cat "$1" /etc/webcheck/browser-manifest.json | cmp - "$2"' \
        bash "$WORKER_IMAGE" "$MANIFEST"
    run docker run --rm --read-only --network none --entrypoint python "$WORKER_IMAGE" \
        -m webcheck browser-manifest verify /etc/webcheck/browser-manifest.json
    run docker run --rm --read-only --network none -v "$PWD/requirements-worker-lock.txt:/lock.txt:ro" \
        --entrypoint python "$WORKER_IMAGE" -m webcheck browser-manifest check-expected \
        /etc/webcheck/browser-manifest.json --lock /lock.txt
    run docker run --rm --network none --entrypoint sh "$WORKER_IMAGE" -c \
        'test ! -e /etc/webcheck/UNPINNED-BROWSER && command -v unshare && command -v setpriv && test "$WEBCHECK_BROWSER_MANIFEST" = /etc/webcheck/browser-manifest.json'
    # a manifest that does not match: at run time the runner refuses (verify exits 1) ...
    local tmp; tmp=$(mktemp -d)
    run python3 - "$MANIFEST" "$tmp/tampered.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
b = m["browsers"]["chromium"]
b["executable_sha256"] = "0" * 64
b["files"][b["executable"]]["sha256"] = "0" * 64
json.dump(m, open(sys.argv[2], "w"))
PY
    run chmod 0644 "$tmp/tampered.json"
    expect_fail "verify against a tampered manifest" "does NOT match" docker run --rm --read-only --network none \
        -v "$tmp/tampered.json:/tampered.json:ro" --entrypoint python "$WORKER_IMAGE" \
        -m webcheck browser-manifest verify /tampered.json
    # ... and at build time the image cannot be built (a copy of the committed tree with the tampered manifest)
    run bash -c 'set -o pipefail; git archive HEAD | tar -x -C "$1" && mkdir -p "$1/deploy/browser" && cp "$1/tampered.json" "$1/$2"' \
        bash "$tmp" "$MANIFEST"
    expect_fail "building the worker against a tampered manifest" "does NOT match" \
        docker build -q -f "$tmp/deploy/Dockerfile.worker" -t webcheck-worker:must-not-exist "$tmp"
    # the proxy configuration with the pinned nginx image
    local nginx_ref
    # `|| true`: with pipefail, grep finding nothing would end the script here silently, before the message below
    nginx_ref=$(grep -ho "${NGINX_BASE//./\\.}@sha256:[0-9a-f]\{64\}" deploy/docker-compose.prod.yml | head -1) || true
    if [ -z "$nginx_ref" ]; then           # review IR-07: never fall back to an unpinned tag
        if [ "$DRY" = 1 ]; then nginx_ref="$NGINX_BASE@sha256:<pinned digest>"
        else die "deploy/docker-compose.prod.yml pins no $NGINX_BASE digest"; fi
    fi
    run mkdir -p "$tmp/tls"
    run openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=webcheck.example.com \
        -keyout "$tmp/tls/privkey.pem" -out "$tmp/tls/fullchain.pem"
    run chmod 0644 "$tmp/tls/privkey.pem"
    run docker run --rm --network none --add-host web:127.0.0.1 \
        -v "$PWD/deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro" \
        -v "$PWD/deploy/nginx/webcheck_proxy.conf:/etc/nginx/webcheck_proxy.conf:ro" \
        -v "$tmp/tls:/etc/nginx/tls:ro" "$nginx_ref" nginx -t
    if [ "${WEBCHECK_NO_TRIVY:-0}" = 1 ]; then     # review WB-08: scanned elsewhere, isolated (the CI workflow)
        echo "note: WEBCHECK_NO_TRIVY=1: no vulnerability scan here (the workflow's isolated scan job runs it)"
    elif command -v trivy >/dev/null && [ "$DRY" = 0 ]; then
        for img in "$WEB_IMAGE" "$WORKER_IMAGE"; do
            trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed "$img" || \
                echo "NOTE: trivy reported HIGH/CRITICAL fixable vulnerabilities in $img: review before release"
        done
    else
        echo "note: trivy not installed: image vulnerability scan not run (recommended, docs/IMAGE_BUILD.md step 7)"
    fi
    ok "image verification passed"
}

record_evidence() {
    local out=${1:?usage: record-evidence OUTFILE}
    if [ "$DRY" = 1 ]; then echo "+ write $out (revision, digests, image ids, manifest summary)"; return; fi
    {
        echo "# Image build record"
        echo
        echo "* revision: \`$(git rev-parse HEAD)\`, version $VERSION, built $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(hostname)"
        echo "* $(docker version --format 'Docker {{.Server.Version}}, buildx' 2>/dev/null) $(docker buildx version 2>/dev/null | awk '{print $2}')"
        echo
        echo "## Base images"
        for f in "${BASE_FILES[@]}"; do grep -ho '[a-z/]*[a-z0-9.-]*:[0-9a-z.-]*@sha256:[0-9a-f]\{64\}' "$f" | sed "s|^|* $f: |"; done | sort -u
        echo
        echo "## Images"
        for img in "$WEB_IMAGE" "$WORKER_IMAGE"; do
            echo "* $img: id \`$(inspect "$img" '{{.Id}}')\`, user $(inspect "$img" '{{.Config.User}}')"
        done
        echo
        echo "## Browser manifest (\`$MANIFEST\`, SHA-256 \`$(sha256sum "$MANIFEST" | cut -d' ' -f1)\`)"
        echo
        echo '```'
        docker run --rm --read-only --network none -v "$PWD/requirements-worker-lock.txt:/lock.txt:ro" \
            --entrypoint python "$WORKER_IMAGE" -m webcheck browser-manifest check-expected \
            /etc/webcheck/browser-manifest.json --lock /lock.txt
        echo '```'
        echo
        echo "Recorded by two independent builds and compared identical: attach both recordings' host.txt and the"
        echo "compare output (docs/IMAGE_BUILD.md, step 4). Reviewed by: ______  (a second person, step 9)."
    } > "$out"
    ok "wrote $out"
}

case "$STEP" in
    preflight) preflight ;;
    pin-bases) pin_bases "$@" ;;
    record) record "$@" ;;
    compare) compare_step "$@" ;;
    adopt) adopt "$@" ;;
    build) build ;;
    verify) verify ;;
    record-evidence) record_evidence "$@" ;;
    *) echo "unknown step: $STEP" >&2; sed -n '2,22p' "$0"; exit 2 ;;
esac
