#!/usr/bin/env bash
# Before a deployment: prove that the images about to be deployed are the ones the reviewed, attested build of a
# reviewed commit produced (docs/DEPLOYMENT.md, "Deploying and rolling back"; docs/IMAGE_BUILD.md, steps 5, 6, 10).
#
#   deploy/scripts/check-release.sh --build-dir DIR --build-run-id ID --build-commit SHA \
#       --web-image REF@sha256:... --worker-image REF@sha256:... [--production] [--version-out FILE]
#
# Run from a checkout of the default branch (the deploy workflow's checkout, with full history).
#   1. the build run: .github/workflows/image-build.yml, concluded `success`, at exactly --build-commit, triggered
#      by a push to an image-build/build/... branch (docs/IMAGE_BUILD.md, step 5) or run by hand on the default
#      branch (--default-branch, default main);
#   2. --build-commit is part of the default branch (reviewed and merged), so the code that was built is the code
#      that was reviewed (review WB-02: the workflow path alone would accept whatever an edited workflow on any
#      image-build branch signed);
#   3. SHA256SUMS and BUILD-RECORD.md carry attestations from that workflow, at that commit, on that branch, made on a
#      GitHub-hosted runner (--source-digest, --signer-digest, --source-ref, --deny-self-hosted-runners);
#   4. the evidence files match SHA256SUMS; BUILD-RECORD.md names --build-commit as its revision (the version
#      deployed is read from it: --version-out);
#   5. each image, pulled by digest, has exactly the image id the attested build recorded (an image id is the
#      digest of the image's configuration: a rebuilt, altered or swapped image differs). Run this where Docker
#      uses the classic image store, as the build did (GitHub-hosted runners do);
#   6. with --production: the committed build record (deploy/browser/BUILD-RECORD.md, step 10: both recordings,
#      host B's compare output, the reviewer) names this build run and both image digests.
# Exit 0 = the release is the attested build of a reviewed commit; anything else = do not deploy.
set -euo pipefail
GH=${GH:-gh}; DOCKER=${DOCKER:-docker}; GIT=${GIT:-git}
REPO=${REPO:-malik-almarshdi/WebCheck}
WORKFLOW=.github/workflows/image-build.yml
die() { echo "check-release: $*" >&2; exit 1; }
DIR=""; RUN_ID=""; COMMIT=""; WEB=""; WORKER=""; PROD=0; VERSION_OUT=""; DEFAULT_BRANCH=main
while [ $# -gt 0 ]; do
    case $1 in
        --build-dir) DIR=$2; shift 2 ;;
        --build-run-id) RUN_ID=$2; shift 2 ;;
        --build-commit) COMMIT=$2; shift 2 ;;
        --web-image) WEB=$2; shift 2 ;;
        --worker-image) WORKER=$2; shift 2 ;;
        --production) PROD=1; shift ;;
        --version-out) VERSION_OUT=$2; shift 2 ;;
        --default-branch) DEFAULT_BRANCH=$2; shift 2 ;;
        *) echo "check-release: unknown argument $1" >&2; exit 2 ;;
    esac
done
[[ $RUN_ID =~ ^[0-9]{1,20}$ ]] || { echo "check-release: --build-run-id is required (a run id)" >&2; exit 2; }
[[ $COMMIT =~ ^[0-9a-f]{40}$ ]] || { echo "check-release: --build-commit is required (a full 40-hex commit)" >&2; exit 2; }
[ -n "$DIR" ] || { echo "check-release: --build-dir is required" >&2; exit 2; }
for img in "$WEB" "$WORKER"; do
    [[ $img =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] || die "not pinned by digest: ${img:-<missing>}"
done
{ [ -f "$DIR/SHA256SUMS" ] && [ -f "$DIR/BUILD-RECORD.md" ]; } || die "$DIR lacks SHA256SUMS or BUILD-RECORD.md"

echo "== 1. build run $RUN_ID"
run=$($GH api "repos/$REPO/actions/runs/$RUN_ID" --jq '[.path, .conclusion, .head_sha, .head_branch, .event] | @tsv') \
    || die "cannot read build run $RUN_ID"
IFS=$'\t' read -r path conclusion sha branch event <<<"$run"
[ "$path" = "$WORKFLOW" ] || die "run $RUN_ID is $path, not $WORKFLOW"
[ "$conclusion" = success ] || die "run $RUN_ID concluded '$conclusion'"
[ "$sha" = "$COMMIT" ] || die "run $RUN_ID built $sha, not $COMMIT"
if [ "$event" = push ]; then
    [[ $branch =~ ^image-build/build/[A-Za-z0-9._/-]+$ ]] || die "run $RUN_ID: a push to '$branch', not an image-build/build/ branch"
elif [ "$event" = workflow_dispatch ]; then
    [ "$branch" = "$DEFAULT_BRANCH" ] || die "run $RUN_ID: run by hand on '$branch', not the default branch"
else
    die "run $RUN_ID was triggered by '$event'"
fi
echo "OK  $WORKFLOW, success, $branch at $COMMIT"

echo "== 2. the built commit is part of the default branch (reviewed and merged)"
$GIT cat-file -e "$COMMIT^{commit}" 2>/dev/null || die "$COMMIT is not in this checkout (fetch the full history)"
$GIT merge-base --is-ancestor "$COMMIT" HEAD || die "$COMMIT is not on the checked-out default branch: not reviewed and merged"
echo "OK  $COMMIT is an ancestor of $($GIT rev-parse HEAD)"

echo "== 3. attestations, bound to that commit and branch, from a GitHub-hosted runner"
for f in SHA256SUMS BUILD-RECORD.md; do
    $GH attestation verify "$DIR/$f" --repo "$REPO" --signer-workflow "$REPO/$WORKFLOW" \
        --source-digest "$COMMIT" --signer-digest "$COMMIT" --source-ref "refs/heads/$branch" \
        --deny-self-hosted-runners > /dev/null || die "$f has no valid attestation from $WORKFLOW at $COMMIT on $branch"
    echo "OK  $f"
done

echo "== 4. evidence files against SHA256SUMS; the record's revision"
(cd "$DIR" && sha256sum -c --ignore-missing SHA256SUMS) || die "an evidence file does not match SHA256SUMS"
for f in webcheck-web.image-id webcheck-worker.image-id BUILD-RECORD.md; do
    grep -qE "^[0-9a-f]{64}  $f\$" "$DIR/SHA256SUMS" || die "$f is not listed in SHA256SUMS"
    [ -f "$DIR/$f" ] || die "$f is missing from $DIR"
done
line=$(grep -m1 '^\* revision: ' "$DIR/BUILD-RECORD.md" || true)
re='^\* revision: `([0-9a-f]{40})`, version ([0-9A-Za-z.+-]+),'
[[ $line =~ $re ]] || die "BUILD-RECORD.md has no revision line"
[ "${BASH_REMATCH[1]}" = "$COMMIT" ] || die "BUILD-RECORD.md records revision ${BASH_REMATCH[1]}, not $COMMIT"
version=${BASH_REMATCH[2]}
echo "OK  revision $COMMIT, version $version"

echo "== 5. registry images against the attested image ids"
for pair in "web $WEB" "worker $WORKER"; do
    read -r name ref <<<"$pair"
    want=$(tr -d '[:space:]' < "$DIR/webcheck-$name.image-id")
    [[ $want =~ ^sha256:[0-9a-f]{64}$ ]] || die "webcheck-$name.image-id is not an image id: $want"
    $DOCKER pull --quiet "$ref" > /dev/null || die "cannot pull $ref"
    got=$($DOCKER image inspect "$ref" --format '{{.Id}}')
    [ "$got" = "$want" ] || die "$ref has image id $got; the attested build recorded $want (a different image: do not deploy)"
    echo "OK  $ref = attested webcheck-$name ($want)"
done

if [ "$PROD" = 1 ]; then
    echo "== 6. production: the committed build record (docs/IMAGE_BUILD.md, step 10)"
    rec=deploy/browser/BUILD-RECORD.md
    [ -f "$rec" ] || die "production needs the committed $rec (both recordings, host B's compare output, the reviewer)"
    for needle in "$RUN_ID" "${WEB##*@}" "${WORKER##*@}"; do
        grep -qF "$needle" "$rec" || die "$rec does not name $needle (this build run and both pushed digests)"
    done
    echo "OK  $rec names run $RUN_ID and both digests"
fi
if [ -n "$VERSION_OUT" ]; then printf '%s\n' "$version" > "$VERSION_OUT"; fi
echo "RELEASE CHECK PASSED"
