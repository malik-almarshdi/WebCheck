#!/bin/sh
# Facts about the build host, for the build evidence (docs/IMAGE_BUILD.md, "Required evidence"). Prints nothing
# secret and makes no network request. On a GitHub-hosted runner it records which runner image built the images,
# which is what makes two GitHub-hosted builds NOT independent of each other (docs/IMAGE_BUILD.md, "Independence").
set -eu
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
echo "kernel: $(uname -srm)"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    echo "os: ${PRETTY_NAME:-unknown}"
fi
# (docker version prints what it knows and exits non-zero when no engine answers)
client=$(docker version --format '{{.Client.Version}}' 2>/dev/null) || true
engine=$(docker version --format '{{.Server.Version}}' 2>/dev/null) || engine=""
echo "docker: client ${client:-unavailable}, engine ${engine:-unavailable}"
echo "buildx: $(docker buildx version 2>/dev/null || echo unavailable)"
echo "runner environment: ${RUNNER_ENVIRONMENT:-not a GitHub Actions runner}"
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "runner image: ${ImageOS:-unknown} ${ImageVersion:-unknown}"
    echo "runner name: ${RUNNER_NAME:-unknown}, arch ${RUNNER_ARCH:-unknown}"
    echo "workflow run: ${GITHUB_SERVER_URL:-}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID:-} (attempt ${GITHUB_RUN_ATTEMPT:-})"
    echo "triggered by: ${GITHUB_EVENT_NAME:-} on ${GITHUB_REF:-} by ${GITHUB_ACTOR:-}"
fi
