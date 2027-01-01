"""Policy checks for the GitHub Actions workflows (run by deploy/scripts/check-deploy-configs.sh, also in CI).

Every workflow: actions pinned to a full commit SHA, explicit top-level permissions, no pull_request_target.
The image build (.github/workflows/image-build.yml, docs/IMAGE_BUILD.md "GitHub Actions"), in addition:
  * it runs only by hand or on image-build/<stage>/** branches: never on pull requests or ordinary pushes;
  * only the attest job may sign (id-token, attestations), and it runs no code but GitHub's attestation action,
    after checking the artifacts' hashes; nothing may write contents or packages;
  * trivy runs in a job with no rights and no secrets, pinned and checksum-checked;
  * secrets appear only as the optional read-only Docker Hub sign-in and in the publish job, which runs only by
    hand, in the image-registry environment, and refuses Docker Hub;
  * no expression is expanded inside a shell script (values reach scripts through env);
  * each stage runs the checked steps of deploy/scripts/build-images.sh;
  * the embedded stage-selection and registry-refusal scripts behave as intended (run here).

Usage: python3 deploy/scripts/check-workflows.py [REPO_ROOT]   (needs PyYAML; exit 0 = all checks passed)
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile

import yaml

SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
ALLOWED_ACTIONS = {"actions/checkout", "actions/upload-artifact", "actions/download-artifact",
                   "actions/attest-build-provenance"}
SIGNING = {"id-token", "attestations"}
NEVER_WRITE = {"contents", "packages", "actions", "deployments", "pull-requests", "issues", "statuses", "checks",
               "security-events", "pages"}

problems: list[str] = []


def bad(msg: str) -> None:
    problems.append(msg)


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if True in doc and "on" not in doc:              # YAML 1.1 reads the key "on" as True
        doc["on"] = doc.pop(True)
    on = doc.get("on")                               # review WB-04: "on: push" and "on: [push, ...]" too
    if isinstance(on, str):
        doc["on"] = {on: None}
    elif isinstance(on, list):
        doc["on"] = {str(x): None for x in on}
    elif on is None:
        doc["on"] = {}
    return doc


def steps(job: dict) -> list[dict]:
    return job.get("steps") or []


def uses_of(job: dict) -> list[str]:
    return [s["uses"] for s in steps(job) if "uses" in s]


def runs_of(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in steps(job))


def _joined(job: dict) -> str:
    """The job's shell scripts with line continuations joined ("docker image p\\<newline>ush" is a push)."""
    return re.sub(r"\\\n\s*", "", runs_of(job))


def secrets_in(obj) -> set[str]:
    return set(re.findall(r"secrets\.([A-Za-z0-9_]+)", yaml.safe_dump(obj)))


def _pinned(u: str) -> bool:
    return u.startswith("./") or bool(SHA_PIN.match(u.split("#")[0].strip()))


def general(name: str, doc: dict) -> None:
    on = doc.get("on") or {}
    if "pull_request_target" in on or "workflow_run" in on:
        bad(f"{name}: pull_request_target / workflow_run run untrusted code with repository rights")
    if "permissions" not in doc:
        bad(f"{name}: no top-level permissions (defaults would apply)")
    if isinstance(doc.get("permissions"), str) and doc["permissions"] != "read-all":
        bad(f"{name}: top-level permissions '{doc['permissions']}'")
    for jname, job in (doc.get("jobs") or {}).items():
        if isinstance(job.get("permissions"), str) and job["permissions"] != "read-all":
            bad(f"{name}/{jname}: permissions '{job['permissions']}'")
        if "uses" in job and not _pinned(str(job["uses"])):            # a reusable workflow (WB-04)
            bad(f"{name}/{jname}: reusable workflow not pinned to a full commit SHA: {job['uses']}")
        if job.get("secrets") == "inherit":
            bad(f"{name}/{jname}: secrets: inherit passes every secret")
        for u in uses_of(job):
            if not _pinned(u):
                bad(f"{name}/{jname}: action not pinned to a full commit SHA: {u}")


def image_build(doc: dict) -> None:
    name = "image-build.yml"
    on = doc.get("on") or {}
    if set(on) != {"workflow_dispatch", "push"}:
        bad(f"{name}: triggers must be exactly workflow_dispatch and push, not {sorted(on)}")
    push = on.get("push") or {}
    branches = push.get("branches") or []
    if set(push) != {"branches"} or sorted(branches) != sorted(
            ["image-build/resolve/**", "image-build/record/**", "image-build/build/**"]):
        bad(f"{name}: push must be limited to image-build/<stage>/** branches, not {push}")
    if doc.get("permissions") != {}:
        bad(f"{name}: top-level permissions must be {{}}")
    jobs = doc.get("jobs") or {}
    expected = {"plan", "resolve", "record", "build", "attest", "scan", "publish"}
    if set(jobs) != expected:
        bad(f"{name}: jobs must be {sorted(expected)}, not {sorted(jobs)}")
    for jname, job in jobs.items():
        for key in ("uses", "secrets", "container", "services"):     # review WB-04
            if key in job:
                bad(f"{name}/{jname}: job-level '{key}' is not allowed in the image build")
        perms = job.get("permissions")
        if perms is None:
            bad(f"{name}/{jname}: no explicit permissions")
            continue
        if not isinstance(perms, dict):
            bad(f"{name}/{jname}: permissions must be listed one by one, not '{perms}'")
            continue
        for k, v in (perms or {}).items():
            if v == "write" and (k in NEVER_WRITE or (k in SIGNING and jname != "attest")):
                bad(f"{name}/{jname}: may not have {k}: write")
        for u in uses_of(job):
            if u.split("@")[0] not in ALLOWED_ACTIONS:
                bad(f"{name}/{jname}: action outside the allowed set: {u}")
        for s in steps(job):
            if "${{" in str(s.get("run", "")):
                bad(f"{name}/{jname}: an expression inside a shell script (pass it through env): {s.get('name')}")
            if s.get("uses", "").startswith("actions/checkout@") and (s.get("with") or {}).get(
                    "persist-credentials") is not False:
                bad(f"{name}/{jname}: checkout must not persist credentials")
        sec = secrets_in(job)
        allowed = {"publish": {"REGISTRY_USERNAME", "REGISTRY_PASSWORD"}}.get(
            jname, {"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN"} if jname in ("resolve", "record", "build") else set())
        if sec - allowed:
            bad(f"{name}/{jname}: secrets not allowed here: {sorted(sec - allowed)}")
        dump = yaml.safe_dump(job)
        # every mention of "secrets" must be secrets.<allowed name>: no secrets[...], toJSON(secrets), secrets.* (WB-04)
        if len(re.findall(r"\bsecrets\b", dump)) != len(re.findall(r"\bsecrets\.[A-Za-z0-9_]+\b", dump)):
            bad(f"{name}/{jname}: secrets used other than as secrets.<name>")
        for s_ in steps(job):
            if s_.get("uses", "").startswith("actions/download-artifact@") and set(s_.get("with") or {}) - {"name",
                                                                                                          "path"}:
                bad(f"{name}/{jname}: download-artifact may take only name and path (no other run, token or pattern)")
        text = _joined(job)
        if jname != "scan" and re.search(r"\btrivy\b", text):
            bad(f"{name}/{jname}: trivy may run only in the isolated scan job")
        if jname != "publish" and re.search(r"(\b(docker|podman|buildah|crane|skopeo|oras|regctl)\b[^\n]*\bpush\b)"
                                            r"|--push\b", text):
            bad(f"{name}/{jname}: only the publish job may push")
    attest = jobs.get("attest", {})
    if (attest.get("permissions") or {}).get("id-token") != "write":
        bad(f"{name}/attest: needs id-token: write to sign")
    shell = [s for s in steps(attest) if "run" in s]
    if len(shell) != 1 or "sha256sum -c" not in str(shell[0].get("run", "")):
        bad(f"{name}/attest: its only shell step must be the hash check (it runs no other code)")
    ast = steps(attest)
    hash_check = next((i for i, s in enumerate(ast) if "sha256sum -c" in str(s.get("run", ""))), None)
    first_attest = next((i for i, s in enumerate(ast) if "attest-build-provenance" in s.get("uses", "")), None)
    if hash_check is None or first_attest is None or hash_check > first_attest:
        bad(f"{name}/attest: the artifacts' hashes must be checked before anything is attested")
    scan = jobs.get("scan", {})
    if scan.get("permissions") != {} or secrets_in(scan):
        bad(f"{name}/scan: trivy must run with no rights and no secrets")
    env = doc.get("env") or {}
    if not re.fullmatch(r"[0-9a-f]{64}", str(env.get("TRIVY_SHA256", ""))) or "sha256sum -c" not in runs_of(scan):
        bad(f"{name}/scan: trivy must be checked against its pinned SHA-256")
    pub = jobs.get("publish", {})
    cond = str(pub.get("if", ""))
    if pub.get("environment") != "image-registry" or "workflow_dispatch" not in cond or "inputs.publish" not in cond:
        bad(f"{name}/publish: must run only by hand, with publish set, in the image-registry environment")
    if "attest" not in (pub.get("needs") or []):
        bad(f"{name}/publish: must wait for the attestations")
    b = "deploy/scripts/build-images.sh "
    for jname, want in {"resolve": [b + "preflight", b + "pin-bases --write"],
                        "record": [b + "preflight", b + "pin-bases --check", b + "record "],
                        "build": [b + "preflight", b + "pin-bases --check", b + "build ", b + "verify",
                                  b + "record-evidence"]}.items():
        text = runs_of(jobs.get(jname, {}))
        for w in want:
            if w not in text:
                bad(f"{name}/{jname}: does not run '{w.replace(b, '').strip()}' of build-images.sh")
    want_if = ("always() && !cancelled() && github.event_name == 'workflow_dispatch' && inputs.publish && "
               "needs.plan.outputs.stage == 'build' && needs.build.result == 'success' && "
               "needs.attest.result == 'success'")
    if " ".join(str(pub.get("if", "")).split()) != want_if:                    # exactly (WB-04)
        bad(f"{name}/publish: its condition must be exactly: {want_if}")
    if "attest" not in (scan.get("needs") or []):
        bad(f"{name}/scan: must wait for the attestations (so it cannot race them)")
    st = _joined(scan)
    for flag in ("FROM scratch", "docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges",
                 "/in:ro", "USER 65534:65534"):
        if flag not in st:
            bad(f"{name}/scan: trivy must run in the isolated container ({flag!r} missing)")
    if re.search(r"(^|[\s\"'])(\S*/)?trivy[\"']?\s+(image|fs|rootfs|repo|sbom|config)\b", st):
        bad(f"{name}/scan: trivy is run directly on the runner, not in the container")
    if str((jobs.get("build", {}).get("env") or {}).get("WEBCHECK_NO_TRIVY")) != "1":
        bad(f"{name}/build: WEBCHECK_NO_TRIVY must be 1 (verify must not run a trivy from PATH)")
    behaviour(jobs)


def _sh(script: str, env: dict) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out")
        open(out, "w").close()
        return subprocess.run(["bash", "-e", "-c", script], env={"PATH": os.environ.get("PATH", ""),
                                                                 "GITHUB_OUTPUT": out, **env},
                              capture_output=True, text=True, timeout=30, cwd=d)


def behaviour(jobs: dict) -> None:
    name = "image-build.yml"
    plan = next((s["run"] for s in steps(jobs.get("plan", {})) if s.get("id") == "stage"), "")
    cases = [({"EVENT": "workflow_dispatch", "INPUT_STAGE": "build", "REF_NAME": "main"}, "build"),
             ({"EVENT": "push", "INPUT_STAGE": "", "REF_NAME": "image-build/record/2027-01"}, "record"),
             ({"EVENT": "push", "INPUT_STAGE": "", "REF_NAME": "image-build/resolve/x"}, "resolve"),
             ({"EVENT": "push", "INPUT_STAGE": "", "REF_NAME": "image-build/publish/x"}, None),
             ({"EVENT": "push", "INPUT_STAGE": "", "REF_NAME": "image-build/build;id/x"}, None),
             ({"EVENT": "workflow_dispatch", "INPUT_STAGE": "rm -rf", "REF_NAME": "main"}, None)]
    for env, want in cases:
        r = _sh(plan, {**env, "GITHUB_SHA": "0" * 40})
        ok = (r.returncode == 0 and f"stage: {want}" in r.stdout) if want else r.returncode != 0
        if not ok:
            bad(f"{name}/plan: {env} gave rc={r.returncode} {r.stdout.strip()} {r.stderr.strip()} (wanted {want})")
    check = next((st for st in steps(jobs.get("publish", {})) if st.get("name") == "Check the artifacts and the registry"),
                 None)
    if check is None:
        bad(f"{name}/publish: the registry check step is missing")
        return
    import hashlib
    for reg, approved, allowed in [("", "", False), ("docker.io", "docker.io", False),
                                   ("docker.io/acme", "docker.io/acme", False),
                                   ("docker.io:443/acme", "docker.io:443/acme", False),
                                   ("index.docker.io/acme", "index.docker.io/acme", False),
                                   ("registry-1.docker.io/acme", "registry-1.docker.io/acme", False),
                                   ("registry.hub.docker.com/acme", "registry.hub.docker.com/acme", False),
                                   ("acme", "acme", False), ("acme/webcheck", "acme/webcheck", False),
                                   ("registry.example.com/../x", "registry.example.com/../x", False),
                                   ("registry.example.com/web check", "registry.example.com/web check", False),
                                   ("reg.example.com/a;curl x", "reg.example.com/a;curl x", False),
                                   ("registry.example.com/webcheck", "", False),
                                   ("registry.example.com/webcheck", "registry.example.com/other", False),
                                   ("registry.example.com/webcheck", "registry.example.com/webcheck", True),
                                   ("registry.example.com:5000/team/webcheck", "registry.example.com:5000/team/webcheck",
                                    True)]:
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "artifact"))
            with open(os.path.join(d, "artifact", "x"), "w") as f:
                f.write("x")
            with open(os.path.join(d, "artifact", "SHA256SUMS"), "w") as f:
                f.write(hashlib.sha256(b"x").hexdigest() + "  x\n")
            expected = hashlib.sha256(open(os.path.join(d, "artifact", "SHA256SUMS"), "rb").read()).hexdigest()
            r = subprocess.run(["bash", "-e", "-c", check["run"]], cwd=d, capture_output=True, text=True, timeout=30,
                               env={"PATH": os.environ.get("PATH", ""), "EXPECTED": expected,
                                    "IMAGE_REGISTRY": reg, "IMAGE_REGISTRY_APPROVED": approved})
        if (r.returncode == 0) != allowed:
            bad(f"{name}/publish: registry {reg!r} (approved {approved!r}) "
                f"{'refused' if allowed else 'accepted'} (rc={r.returncode} {r.stderr.strip()[:120]})")


def main(root: str) -> int:
    wf = os.path.join(root, ".github", "workflows")
    for f in sorted(os.listdir(wf)):
        if f.endswith((".yml", ".yaml")):
            doc = load(os.path.join(wf, f))
            general(f, doc)
            if f == "image-build.yml":
                image_build(doc)
    if not os.path.exists(os.path.join(wf, "image-build.yml")):
        bad("image-build.yml is missing")
    for p in problems:
        print(f"FAIL: {p}")
    print("workflow policy: " + ("passed" if not problems else f"{len(problems)} problem(s)"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.getcwd()))
