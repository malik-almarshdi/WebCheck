"""Policy checks for the Kubernetes manifests (run by deploy/scripts/check-deploy-configs.sh, also in CI).

kubeconform checks that every resource is valid; this checks that the manifests keep the isolation the
deployment relies on (docs/DEPLOYMENT.md, docs/CLOUD_ARCHITECTURE.md):

  * the base set (deploy/k8s): namespace `webcheck` enforces Pod Security "restricted"; default-deny policies; every
    pod runs as non-root with no service-account token, RuntimeDefault seccomp, no privilege escalation, a
    read-only root and ALL capabilities dropped; web and HTTP workers have a PodDisruptionBudget and spread over
    zones; the base set never includes the browser workers;
  * the browser set (deploy/k8s/browser): its own namespace (Pod Security "baseline" enforced, "restricted"
    warned and audited); a user namespace (hostUsers: false); exactly the six documented capabilities and never
    SYS_ADMIN or privileged mode; a Localhost seccomp profile and no-new-privileges; a read-only root; only on the
    tainted browser node pool; no service-account token; a PodDisruptionBudget; its egress policy identical to
    the HTTP workers' (the same private-address exceptions);
  * images: every container names the registry image, never `latest`.

It reads the resource files the kustomizations list (no patches or overlays are used); an overlay added later
must be checked on its rendered output.

Like check-workflows.py, this guards against ACCIDENTAL weakening; it is not a security boundary, and every change
to the manifests still needs a reviewer.

Usage: python3 deploy/scripts/check-k8s.py [REPO_ROOT]        (needs PyYAML; exit 0 = all checks passed)
       python3 deploy/scripts/check-k8s.py --self-test [ROOT] (each rule must catch a deliberately broken copy)
       ... [--self-test] --gcp RENDERED.yaml [ROOT]            (the GKE overlay, rendered by kustomize)
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import yaml

BROWSER_CAPS = {"SETUID", "SETGID", "SETPCAP", "CHOWN", "DAC_OVERRIDE", "KILL"}


def load(root: Path) -> dict:
    """{set name: [resources]} for the two kustomizations, in their listed order."""
    sets = {}
    for name, rel in (("base", "deploy/k8s"), ("browser", "deploy/k8s/browser")):
        d = root / rel
        kust = yaml.safe_load((d / "kustomization.yaml").read_text())
        docs = []
        for res in kust["resources"]:
            docs += [x for x in yaml.safe_load_all((d / res).read_text()) if x]
        sets[name] = {"resources": kust["resources"], "docs": docs}
    return sets


def _of(docs, kind):
    return [d for d in docs if d.get("kind") == kind]


def _pod_specs(docs):
    for d in docs:
        if d.get("kind") in ("Deployment", "Job", "StatefulSet", "DaemonSet"):
            yield d["metadata"]["name"], d["spec"]["template"]["spec"]


def _containers(spec):
    return spec.get("initContainers", []) + spec.get("containers", [])


def check(sets: dict) -> list[str]:
    errs: list[str] = []
    base, browser = sets["base"]["docs"], sets["browser"]["docs"]

    # ---- base set
    if any("browser" in r for r in sets["base"]["resources"]):
        errs.append("base kustomization includes a browser resource")
    if any(d["metadata"].get("namespace") == "webcheck-browser" for d in base if "metadata" in d):
        errs.append("base set contains a webcheck-browser resource")
    ns = [d for d in _of(base, "Namespace") if d["metadata"]["name"] == "webcheck"]
    labels = ns[0]["metadata"].get("labels", {}) if ns else {}
    if labels.get("pod-security.kubernetes.io/enforce") != "restricted":
        errs.append("namespace webcheck does not enforce Pod Security restricted")
    for name, spec in _pod_specs(base):
        sc = spec.get("securityContext", {})
        if spec.get("automountServiceAccountToken") is not False:
            errs.append(f"{name}: service-account token mounted")
        if sc.get("runAsNonRoot") is not True or sc.get("runAsUser", 0) == 0:
            errs.append(f"{name}: not non-root")
        if sc.get("seccompProfile", {}).get("type") != "RuntimeDefault":
            errs.append(f"{name}: seccomp is not RuntimeDefault")
        if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
            errs.append(f"{name}: host namespace")
        for c in _containers(spec):
            csc = c.get("securityContext", {})
            if csc.get("allowPrivilegeEscalation") is not False:
                errs.append(f"{name}/{c['name']}: privilege escalation allowed")
            if csc.get("readOnlyRootFilesystem") is not True:
                errs.append(f"{name}/{c['name']}: writable root")
            if csc.get("capabilities", {}).get("drop") != ["ALL"] or csc.get("capabilities", {}).get("add"):
                errs.append(f"{name}/{c['name']}: capabilities not dropped to none")
            if csc.get("privileged"):
                errs.append(f"{name}/{c['name']}: privileged")
            if csc.get("runAsUser") == 0 or csc.get("runAsNonRoot") is False:
                errs.append(f"{name}/{c['name']}: container overrides the pod to run as root (not non-root)")
            if "seccompProfile" in csc and csc["seccompProfile"].get("type") != "RuntimeDefault":
                errs.append(f"{name}/{c['name']}: container overrides seccomp (not RuntimeDefault)")
    pdb_sel = [d["spec"]["selector"]["matchLabels"].get("app.kubernetes.io/component") for d in _of(base, "PodDisruptionBudget")]
    for comp in ("web", "worker"):
        if comp not in pdb_sel:
            errs.append(f"base: no PodDisruptionBudget for {comp}")
    for d in _of(base, "Deployment"):
        keys = [t.get("topologyKey") for t in d["spec"]["template"]["spec"].get("topologySpreadConstraints", [])]
        if "topology.kubernetes.io/zone" not in keys:
            errs.append(f"{d['metadata']['name']}: not spread over zones")
    policies = {d["metadata"]["name"]: d for d in _of(base, "NetworkPolicy")}
    if "default-deny" not in policies or policies["default-deny"]["spec"].get("podSelector") != {} or \
            set(policies["default-deny"]["spec"].get("policyTypes", [])) != {"Ingress", "Egress"}:
        errs.append("base: no default-deny NetworkPolicy for both Ingress and Egress")

    # ---- browser set
    bns = [d for d in _of(browser, "Namespace") if d["metadata"]["name"] == "webcheck-browser"]
    bl = bns[0]["metadata"].get("labels", {}) if bns else {}
    if bl.get("pod-security.kubernetes.io/enforce") not in ("baseline", "restricted"):
        errs.append("namespace webcheck-browser does not enforce Pod Security baseline")
    if bl.get("pod-security.kubernetes.io/warn") != "restricted" or bl.get("pod-security.kubernetes.io/audit") != "restricted":
        errs.append("namespace webcheck-browser does not warn and audit at restricted")
    if any(d["metadata"].get("namespace") not in (None, "webcheck-browser") for d in browser if d.get("kind") != "Namespace"):
        errs.append("browser set has a resource outside webcheck-browser")
    workers = [(n, s) for n, s in _pod_specs(browser)]
    if len(workers) != 1:
        errs.append(f"browser set: expected one workload, found {len(workers)}")
    for name, spec in workers:
        sc = spec.get("securityContext", {})
        if spec.get("hostUsers") is not False:
            errs.append(f"{name}: no user namespace (hostUsers must be false)")
        if spec.get("automountServiceAccountToken") is not False:
            errs.append(f"{name}: service-account token mounted")
        if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
            errs.append(f"{name}: host namespace")
        if any("hostPath" in v for v in spec.get("volumes", [])):
            errs.append(f"{name}: hostPath volume")
        if sc.get("seccompProfile", {}).get("type") != "Localhost" or \
                not sc["seccompProfile"].get("localhostProfile", "").endswith("webcheck-browser-worker.json"):
            errs.append(f"{name}: seccomp is not the webcheck-browser-worker Localhost profile")
        if spec.get("nodeSelector", {}).get("webcheck.io/pool") != "browser":
            errs.append(f"{name}: not pinned to the browser node pool")
        if not any(t.get("key") == "webcheck.io/browser" and t.get("effect") == "NoSchedule" for t in spec.get("tolerations", [])):
            errs.append(f"{name}: no toleration for the browser pool's taint")
        for c in _containers(spec):
            csc = c.get("securityContext", {})
            caps = csc.get("capabilities", {})
            if csc.get("privileged"):
                errs.append(f"{name}/{c['name']}: privileged")
            if csc.get("allowPrivilegeEscalation") is not False:
                errs.append(f"{name}/{c['name']}: privilege escalation allowed")
            if csc.get("readOnlyRootFilesystem") is not True:
                errs.append(f"{name}/{c['name']}: writable root")
            if caps.get("drop") != ["ALL"]:
                errs.append(f"{name}/{c['name']}: capabilities not dropped first")
            if "seccompProfile" in csc:
                errs.append(f"{name}/{c['name']}: container overrides the Localhost seccomp profile")
            added = set(caps.get("add", []))
            if c["name"] == "worker":
                if added != BROWSER_CAPS:
                    errs.append(f"{name}/worker: capabilities {sorted(added)} are not exactly {sorted(BROWSER_CAPS)}")
            elif added:
                errs.append(f"{name}/{c['name']}: adds capabilities")
            if {"SYS_ADMIN", "CAP_SYS_ADMIN", "ALL"} & added:
                errs.append(f"{name}/{c['name']}: adds the SYS_ADMIN capability")
    if not _of(browser, "PodDisruptionBudget"):
        errs.append("browser: no PodDisruptionBudget")
    bpol = {d["metadata"]["name"]: d for d in _of(browser, "NetworkPolicy")}
    if "default-deny" not in bpol or bpol["default-deny"]["spec"].get("podSelector") != {} or \
            set(bpol["default-deny"]["spec"].get("policyTypes", [])) != {"Ingress", "Egress"}:
        errs.append("browser: no default-deny NetworkPolicy for both Ingress and Egress")
    if "worker" in policies and "browser-worker" in bpol:
        if bpol["browser-worker"]["spec"].get("egress") != policies["worker"]["spec"].get("egress"):
            errs.append("browser-worker egress differs from the HTTP workers' egress")
        if bpol["browser-worker"]["spec"].get("ingress") != []:
            errs.append("browser-worker accepts ingress")
    else:
        errs.append("browser-worker or worker NetworkPolicy missing")

    # ---- images
    for name, spec in list(_pod_specs(base)) + list(_pod_specs(browser)):
        for c in _containers(spec):
            img = c.get("image", "")
            if img.endswith(":latest") or ":" not in img.split("/")[-1] and "@" not in img:
                errs.append(f"{name}/{c['name']}: image {img!r} has no tag or digest, or uses latest")
    return errs


GFE = {"130.211.0.0/22", "35.191.0.0/16"}         # Google's load-balancer and health-check ranges


def check_gcp(docs: list) -> list[str]:
    """The GKE overlay (deploy/gcp/k8s, rendered): the base set's isolation still holds, the web pods trust exactly
    Google's load balancer, accept traffic only from it and from monitoring, and the edge keeps its controls."""
    errs: list[str] = []
    web = next((d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "webcheck-web"), None)
    env = {e["name"]: e.get("value") for c in (web or {}).get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
           for e in c.get("env", [])}
    want = {"WEBCHECK_TRUST_PROXY": "2", "WEBCHECK_TRUST_PROXY_PROTO": "1", "WEBCHECK_TRUST_PROXY_HOST": "0"}
    for k, v in want.items():
        if env.get(k) != v:
            errs.append(f"gcp web: {k} is {env.get(k)!r}, must be {v!r} behind Google's load balancer")
    if set((env.get("GUNICORN_FORWARDED_ALLOW_IPS") or "").split(",")) != GFE:
        errs.append("gcp web: GUNICORN_FORWARDED_ALLOW_IPS must be exactly Google's front-end ranges")
    pol = next((d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "web"), None)
    blocks, namespaces, ports = set(), set(), set()
    for rule in (pol or {}).get("spec", {}).get("ingress", []):
        for f in rule.get("from", []):
            if "ipBlock" in f:
                blocks.add(f["ipBlock"].get("cidr"))
                if f["ipBlock"].get("except"):
                    blocks.add("except")
            if "namespaceSelector" in f:
                namespaces.add(f["namespaceSelector"].get("matchLabels", {}).get("kubernetes.io/metadata.name"))
            if "podSelector" in f and "namespaceSelector" not in f:
                namespaces.add("<pods in webcheck>")
        ports |= {p.get("port") for p in rule.get("ports", [])}
        if not rule.get("from") or not rule.get("ports"):
            errs.append("gcp web NetworkPolicy: an ingress rule without from or ports admits everything")
    if blocks != GFE:
        errs.append(f"gcp web NetworkPolicy: ipBlocks {sorted(b for b in blocks if b)} must be exactly Google's front-end ranges")
    if not namespaces <= {"monitoring", "gmp-system"}:
        errs.append(f"gcp web NetworkPolicy: namespaces {sorted(n for n in namespaces if n)} beyond monitoring")
    if ports != {8000}:
        errs.append(f"gcp web NetworkPolicy: ports {sorted(ports)} (only 8000)")
    svc = next((d for d in docs if d.get("kind") == "Service" and d["metadata"]["name"] == "webcheck-web"), {})
    ann = svc.get("metadata", {}).get("annotations", {})
    if '"ingress": true' not in ann.get("cloud.google.com/neg", "") or "webcheck-web" not in ann.get("cloud.google.com/backend-config", ""):
        errs.append("gcp web Service: needs container-native load balancing and its BackendConfig")
    bc = next((d for d in docs if d.get("kind") == "BackendConfig"), {})
    if not bc.get("spec", {}).get("securityPolicy", {}).get("name"):
        errs.append("gcp BackendConfig: no Cloud Armor securityPolicy")
    if not isinstance(bc.get("spec", {}).get("timeoutSec"), int) or bc["spec"]["timeoutSec"] <= 60:
        errs.append("gcp BackendConfig: backend timeoutSec must be above gunicorn's 60 s worker timeout (GCP-03)")
    if bc.get("spec", {}).get("logging", {}).get("enable") is not False:
        errs.append("gcp BackendConfig: request logging must be off (the URL log holds one-time tokens, review GCP-01)")
    fc = next((d for d in docs if d.get("kind") == "FrontendConfig"), {})
    if fc.get("spec", {}).get("redirectToHttps", {}).get("enabled") is not True or not fc.get("spec", {}).get("sslPolicy"):
        errs.append("gcp FrontendConfig: needs the HTTPS redirect and the SSL policy")
    ing = [d for d in docs if d.get("kind") == "Ingress"]
    if len(ing) != 1:
        errs.append(f"gcp: expected one Ingress, found {len(ing)}")
    else:
        a = ing[0]["metadata"].get("annotations", {})
        if not a.get("networking.gke.io/managed-certificates") or not a.get("networking.gke.io/v1beta1.FrontendConfig"):
            errs.append("gcp Ingress: needs the managed certificate and the FrontendConfig")
        if ing[0]["spec"].get("defaultBackend", {}).get("service", {}).get("name") != "webcheck-web" or ing[0]["spec"].get("rules"):
            errs.append("gcp Ingress: only the web Service, as the default backend")
    return errs


def self_test_gcp(docs: list) -> list[str]:
    if check_gcp(docs):
        return ["self-test: the unmodified GKE overlay does not pass"]

    def web_env(d, name, value):
        for c in next(x for x in d if x.get("kind") == "Deployment" and x["metadata"]["name"] == "webcheck-web")["spec"]["template"]["spec"]["containers"]:
            for e in c.get("env", []):
                if e["name"] == name:
                    e["value"] = value

    def pol(d):
        return next(x for x in d if x.get("kind") == "NetworkPolicy" and x["metadata"]["name"] == "web")["spec"]
    mutations = {
        "WEBCHECK_TRUST_PROXY_HOST": lambda d: web_env(d, "WEBCHECK_TRUST_PROXY_HOST", "1"),
        "WEBCHECK_TRUST_PROXY_PROTO": lambda d: web_env(d, "WEBCHECK_TRUST_PROXY_PROTO", "2"),
        "front-end ranges": lambda d: web_env(d, "GUNICORN_FORWARDED_ALLOW_IPS", "0.0.0.0/0"),
        "ipBlocks": lambda d: pol(d)["ingress"][0]["from"].append({"ipBlock": {"cidr": "0.0.0.0/0"}}),
        "admits everything": lambda d: pol(d)["ingress"].append({"ports": [{"port": 8000}]}),
        "securityPolicy": lambda d: next(x for x in d if x.get("kind") == "BackendConfig")["spec"].pop("securityPolicy"),
        "timeoutSec": lambda d: next(x for x in d if x.get("kind") == "BackendConfig")["spec"].update(timeoutSec=60),
        "request logging": lambda d: next(x for x in d if x.get("kind") == "BackendConfig")["spec"]["logging"].update(enable=True),
        "HTTPS redirect": lambda d: next(x for x in d if x.get("kind") == "FrontendConfig")["spec"]["redirectToHttps"].update(enabled=False),
    }
    out = []
    for key, m in mutations.items():
        d = copy.deepcopy(docs)
        m(d)
        if not any(key.lower() in e.lower() for e in check_gcp(d)):
            out.append(f"self-test (gcp): breaking {key!r} was not caught")
    return out


def self_test(root: Path) -> list[str]:
    """Each mutation must make check() report at least one error mentioning its keyword."""
    good = load(root)
    if check(good):
        return ["self-test: the unmodified manifests do not pass"]

    def bw(s):  # the browser workload's pod spec
        return next(sp for _, sp in _pod_specs(s["browser"]["docs"]))

    def worker_c(s):
        return next(c for c in bw(s)["containers"] if c["name"] == "worker")

    def web(s):
        return next(d for d in s["base"]["docs"] if d.get("kind") == "Deployment" and d["metadata"]["name"] == "webcheck-web")

    mutations = {
        "user namespace": lambda s: bw(s).update(hostUsers=True),
        "adds the SYS_ADMIN capability": lambda s: worker_c(s)["securityContext"]["capabilities"]["add"].append("SYS_ADMIN"),
        "overrides the Localhost seccomp": lambda s: worker_c(s)["securityContext"].update(seccompProfile={"type": "Unconfined"}),
        "overrides the pod to run as root": lambda s: web(s)["spec"]["template"]["spec"]["containers"][0]
                                                      ["securityContext"].update(runAsUser=0),
        "overrides seccomp (not RuntimeDefault)": lambda s: web(s)["spec"]["template"]["spec"]["containers"][0]
                                                            ["securityContext"].update(seccompProfile={"type": "Unconfined"}),
        "for both Ingress and Egress": lambda s: next(d for d in s["base"]["docs"] if d.get("kind") == "NetworkPolicy"
                                                      and d["metadata"]["name"] == "default-deny")["spec"]
                                                 .update(policyTypes=["Ingress"]),
        "privileged": lambda s: worker_c(s)["securityContext"].update(privileged=True),
        "privilege escalation": lambda s: worker_c(s)["securityContext"].update(allowPrivilegeEscalation=True),
        "Localhost profile": lambda s: bw(s)["securityContext"].update(seccompProfile={"type": "Unconfined"}),
        "browser node pool": lambda s: bw(s).pop("nodeSelector"),
        "hostPath": lambda s: bw(s)["volumes"].append({"name": "x", "hostPath": {"path": "/"}}),
        "egress differs": lambda s: next(d for d in s["browser"]["docs"] if d.get("kind") == "NetworkPolicy"
                                         and d["metadata"]["name"] == "browser-worker")["spec"]["egress"][-1]["to"][0]
                                    ["ipBlock"]["except"].remove("169.254.0.0/16"),
        "includes a browser": lambda s: s["base"]["resources"].append("browser/worker.yaml"),
        "restricted": lambda s: next(d for d in s["base"]["docs"] if d.get("kind") == "Namespace")
                                ["metadata"]["labels"].update({"pod-security.kubernetes.io/enforce": "baseline"}),
        "not non-root": lambda s: web(s)["spec"]["template"]["spec"]["securityContext"].update(runAsUser=0),
        "token mounted": lambda s: web(s)["spec"]["template"]["spec"].update(automountServiceAccountToken=True),
        "over zones": lambda s: web(s)["spec"]["template"]["spec"].pop("topologySpreadConstraints"),
        "PodDisruptionBudget for web": lambda s: s["base"]["docs"].remove(next(
            d for d in s["base"]["docs"] if d.get("kind") == "PodDisruptionBudget" and d["metadata"]["name"] == "webcheck-web")),
        "latest": lambda s: web(s)["spec"]["template"]["spec"]["containers"][0].update(image="registry.example.com/x:latest"),
    }
    out = []
    for key, mutate in mutations.items():
        s = copy.deepcopy(good)
        mutate(s)
        errs = check(s)
        if not any(key.lower() in e.lower() for e in errs):
            out.append(f"self-test: breaking {key!r} was not caught (errors: {errs})")
    return out


def main(argv: list[str]) -> int:
    selftest = "--self-test" in argv
    args = [a for a in argv if a != "--self-test"]
    gcp = None
    if "--gcp" in args:
        i = args.index("--gcp")
        gcp = args[i + 1]
        del args[i:i + 2]
    root = Path(args[0] if args else ".").resolve()
    if gcp:
        docs = [x for x in yaml.safe_load_all(Path(gcp).read_text()) if x]
        if selftest:
            errs = self_test_gcp(docs)
        else:
            sets = load(root)
            errs = check_gcp(docs) + check({"base": {"resources": [], "docs": docs}, "browser": sets["browser"]})
    else:
        errs = self_test(root) if selftest else check(load(root))
    for e in errs:
        print("FAIL:", e)
    if not errs:
        print("kubernetes policy: self-test passed (every rule catches its broken copy)" if selftest
              else "kubernetes policy: passed")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
