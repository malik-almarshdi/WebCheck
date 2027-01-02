#!/usr/bin/env bash
# Checks the deployment files with the real tools, not only by reading them (production readiness):
#   * promtool: alert rules and Prometheus configuration parse, and the alert unit tests pass
#     (deploy/monitoring/webcheck-alerts.test.yml: every alert fires when it should and stays silent otherwise)
#   * kustomize + kubeconform: the Kubernetes set renders and every resource is valid for the target version
#   * hadolint: both Dockerfiles
#   * shellcheck: the deployment scripts (warnings are errors), the lab scripts (errors only)
#   * systemd-analyze: the units verify (with stub binaries in a scratch prefix if WebCheck is not installed)
#   * actionlint (with shellcheck on every run: script) and deploy/scripts/check-workflows.py: the GitHub Actions
#     workflows, including the image build's security policy (PyYAML installed with --require-hashes)
#   * deploy/scripts/check-k8s.py: the Kubernetes manifests keep their isolation (Pod Security levels, non-root,
#     capabilities, the browser workers' own namespace, node pool and user namespace, identical egress rules); its
#     --self-test proves each rule catches a broken copy
#
# Usage: deploy/scripts/check-deploy-configs.sh [TOOLS_DIR]      (default: ./.deploy-tools, created if missing)
# Tools are downloaded once, at pinned versions, and each file is checked against the SHA-256 written below
# (taken from the projects' own published checksum files on 2027-01-01). Needs: curl, tar, python3, and for the
# systemd check systemd-analyze (skipped with a note when absent). Exit status 1 if any check fails.
set -euo pipefail
cd "$(dirname "$0")/../.."
TOOLS=${1:-.deploy-tools}
K8S_VERSION=${K8S_VERSION:-1.31.0}
mkdir -p "$TOOLS"
TOOLS=$(cd "$TOOLS" && pwd)
fail=0
step() { printf '\n== %s\n' "$*"; }
bad() { echo "FAIL: $*"; fail=1; }

fetch() {   # fetch NAME URL SHA256
    local name=$1 url=$2 sum=$3
    if [ ! -f "$TOOLS/$name" ] || ! echo "$sum  $TOOLS/$name" | sha256sum -c --status -; then
        curl -fsSL --retry 3 --max-time 300 -o "$TOOLS/$name.part" "$url"
        echo "$sum  $TOOLS/$name.part" | sha256sum -c --status - || { echo "checksum mismatch: $url" >&2; exit 2; }
        mv "$TOOLS/$name.part" "$TOOLS/$name"
    fi
}
fetch kubeconform.tgz https://github.com/yannh/kubeconform/releases/download/v0.6.7/kubeconform-linux-amd64.tar.gz \
    95f14e87aa28c09d5941f11bd024c1d02fdc0303ccaa23f61cef67bc92619d73
fetch kustomize.tgz https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.4.3/kustomize_v5.4.3_linux_amd64.tar.gz \
    3669470b454d865c8184d6bce78df05e977c9aea31c30df3c669317d43bcc7a7
fetch hadolint https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-x86_64 \
    56de6d5e5ec427e17b74fa48d51271c7fc0d61244bf5c90e828aab8362d55010
fetch prometheus.tgz https://github.com/prometheus/prometheus/releases/download/v3.5.0/prometheus-3.5.0.linux-amd64.tar.gz \
    e811827af26d822afb09a4f28314f61b618b12cff5369835a67f674d8b46f39a
fetch shellcheck.whl https://files.pythonhosted.org/packages/py2.py3/s/shellcheck_py/shellcheck_py-0.10.0.1-py2.py3-none-manylinux_2_5_x86_64.manylinux1_x86_64.manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
    c1c266f7f54cd286057c592ead3095f93d123acdcabf048879a7d8900c3aac7b
fetch actionlint.tgz https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
    8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
fetch tofu.zip https://github.com/opentofu/opentofu/releases/download/v1.13.14/tofu_1.13.14_linux_amd64.zip \
    0d0db2d476be176904cb4f3052560ee9ca2c85cf6c8d707186988ffd4ef18bea
# Every run extracts the tools again from the archives just checked, so a binary left in TOOLS_DIR (changed, or
# from an older pinned version) is never used unchecked (review IR-04). hadolint is the checked file itself.
tar -xzf "$TOOLS/kubeconform.tgz" -C "$TOOLS" kubeconform
tar -xzf "$TOOLS/kustomize.tgz" -C "$TOOLS" kustomize
tar -xzf "$TOOLS/prometheus.tgz" -C "$TOOLS" --strip-components=1 prometheus-3.5.0.linux-amd64/promtool
chmod +x "$TOOLS/hadolint"
python3 -I -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); open(sys.argv[2],'wb').write(z.read('shellcheck_py-0.10.0.1.data/scripts/shellcheck'))" \
    "$TOOLS/shellcheck.whl" "$TOOLS/shellcheck"
chmod +x "$TOOLS/shellcheck"
tar -xzf "$TOOLS/actionlint.tgz" -C "$TOOLS" actionlint
python3 -I -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); open(sys.argv[2],'wb').write(z.read('tofu'))" \
    "$TOOLS/tofu.zip" "$TOOLS/tofu"
chmod +x "$TOOLS/tofu"

step "promtool: rules, configuration, alert unit tests"
"$TOOLS/promtool" check rules deploy/monitoring/webcheck-alerts.yml || bad "alert rules"
"$TOOLS/promtool" check config --syntax-only deploy/monitoring/prometheus.yml || bad "prometheus.yml"
(cd deploy/monitoring && "$TOOLS/promtool" test rules webcheck-alerts.test.yml) || bad "alert unit tests"

for set in deploy/k8s deploy/k8s/browser; do
    step "kustomize build $set | kubeconform (Kubernetes $K8S_VERSION, strict)"
    if "$TOOLS/kustomize" build "$set" > "$TOOLS/rendered.yaml"; then
        "$TOOLS/kubeconform" -strict -summary -kubernetes-version "$K8S_VERSION" "$TOOLS/rendered.yaml" || bad "kubeconform $set"
    else
        bad "kustomize build $set"
    fi
done

step "the Google Cloud overlay (deploy/gcp/k8s) and the deploy role: kustomize | kubeconform"
# the overlay's Google-specific kinds have no public schema: skipped by kubeconform, checked by check-k8s.py --gcp
if "$TOOLS/kustomize" build deploy/gcp/k8s > "$TOOLS/rendered-gcp.yaml"; then
    "$TOOLS/kubeconform" -strict -summary -kubernetes-version "$K8S_VERSION" \
        -skip BackendConfig,FrontendConfig,ManagedCertificate "$TOOLS/rendered-gcp.yaml" || bad "kubeconform deploy/gcp/k8s"
else
    bad "kustomize build deploy/gcp/k8s"
fi
"$TOOLS/kubeconform" -strict -summary -kubernetes-version "$K8S_VERSION" deploy/gcp/deploy-rbac.yaml || bad "kubeconform deploy-rbac"

step "OpenTofu: fmt and validate deploy/gcp/terraform (no credentials, no plan)"
# The provider comes from the OpenTofu registry, or from a mirror given in TF_CLI_CONFIG_FILE. No state, no backend.
tofu_check() {
    "$TOOLS/tofu" fmt -check -recursive . || return 1
    TF_DATA_DIR="$TOOLS/tofu-data" "$TOOLS/tofu" init -backend=false -input=false -no-color > "$TOOLS/tofu-init.log" 2>&1 \
        || { tail -20 "$TOOLS/tofu-init.log"; return 1; }
    TF_DATA_DIR="$TOOLS/tofu-data" "$TOOLS/tofu" validate -no-color
}
(cd deploy/gcp/terraform && { tofu_check; rc=$?
    git ls-files --error-unmatch .terraform.lock.hcl > /dev/null 2>&1 || rm -f .terraform.lock.hcl   # only an untracked one
    exit "$rc"; }) || bad "tofu fmt/validate"

step "hadolint"
"$TOOLS/hadolint" deploy/Dockerfile deploy/Dockerfile.worker && echo "clean" || bad "hadolint"

step "shellcheck"
mapfile -t DEPLOY_SH < <(git ls-files 'deploy/*.sh')
mapfile -t OTHER_SH < <(git ls-files '*.sh' | grep -v '^deploy/')
"$TOOLS/shellcheck" -S warning "${DEPLOY_SH[@]}" && echo "deploy scripts: clean (warnings are errors)" || bad "shellcheck deploy"
"$TOOLS/shellcheck" -S error "${OTHER_SH[@]}" && echo "lab and demo scripts: no errors" || bad "shellcheck lab"

step "systemd-analyze verify"
if command -v systemd-analyze >/dev/null; then
    stub=""
    if [ ! -x /opt/webcheck/venv/bin/python ]; then
        # the units name /opt/webcheck/venv/bin/{python,gunicorn}; verify checks they exist and are executable
        if [ -w /opt ] || [ -w /opt/webcheck/venv/bin ] || [ "$(id -u)" = 0 ]; then
            stub=/opt/webcheck/venv/bin
            mkdir -p "$stub"
            for b in python gunicorn; do [ -e "$stub/$b" ] || { printf '#!/bin/sh\nexit 0\n' > "$stub/$b"; chmod +x "$stub/$b"; }; done
        else
            echo "note: /opt/webcheck is not installed and /opt is not writable; executable checks may report missing binaries"
        fi
    fi
    for u in webcheck-migrate.service webcheck-web.service webcheck-worker@.service; do
        out=$(systemd-analyze verify --man=no "$PWD/deploy/systemd/$u" 2>&1 || true)
        # warnings about the host's own units (/usr/lib/systemd/..., /etc/systemd/...) are not about ours: shown as
        # notes, not counted
        other=$(printf '%s\n' "$out" | grep -E '^/(usr/lib|lib|etc|run)/systemd/' || true)
        ours=$(printf '%s\n' "$out" | grep -vE '^/(usr/lib|lib|etc|run)/systemd/' | grep -v '^$' || true)
        [ -z "$other" ] || printf 'note (host units, not checked): %s\n' "$other"
        if [ -n "$ours" ]; then echo "$ours"; bad "systemd $u"; else echo "$u: ok"; fi
        systemd-analyze security --offline=true --man=no "$PWD/deploy/systemd/$u" 2>/dev/null | tail -1 || true
    done
    [ -n "$stub" ] && echo "(stub binaries written to $stub for the check)"
else
    echo "note: systemd-analyze not available: units not verified"
fi

echo
step "GitHub Actions workflows: actionlint, and the image build's security policy"
"$TOOLS/actionlint" -shellcheck "$TOOLS/shellcheck" .github/workflows/*.yml || bad "actionlint"
rm -rf "${TOOLS:?}/pyyaml"
python3 -m pip install --quiet --disable-pip-version-check --no-deps --only-binary=:all: --target "$TOOLS/pyyaml" \
    --require-hashes -r deploy/scripts/check-workflows-requirements.txt || bad "PyYAML (hash-checked install)"
PYTHONPATH="$TOOLS/pyyaml" python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import runpy; sys.argv = ["check-workflows", "."]; runpy.run_path("deploy/scripts/check-workflows.py", run_name="__main__")' \
    "$TOOLS/pyyaml" || bad "workflow policy (deploy/scripts/check-workflows.py)"

step "Kubernetes isolation policy (deploy/scripts/check-k8s.py), and its self-test"
for mode in "" --self-test; do
    # shellcheck disable=SC2086  # $mode is empty or one fixed flag
    PYTHONPATH="$TOOLS/pyyaml" python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import runpy; sys.argv = ["check-k8s"] + sys.argv[2:] + ["."]; runpy.run_path("deploy/scripts/check-k8s.py", run_name="__main__")' \
        "$TOOLS/pyyaml" $mode || bad "kubernetes policy ${mode:-check}"
done
step "Kubernetes policy for the GKE overlay (check-k8s.py --gcp, on the rendering above), and its self-test"
for mode in "" --self-test; do
    # shellcheck disable=SC2086  # $mode is empty or one fixed flag
    PYTHONPATH="$TOOLS/pyyaml" python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import runpy; sys.argv = ["check-k8s"] + sys.argv[2:] + ["."]; runpy.run_path("deploy/scripts/check-k8s.py", run_name="__main__")' \
        "$TOOLS/pyyaml" $mode --gcp "$TOOLS/rendered-gcp.yaml" || bad "kubernetes policy, GKE overlay ${mode:-check}"
done

if [ "$fail" = 0 ]; then echo "ALL DEPLOYMENT CONFIGURATION CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit "$fail"
