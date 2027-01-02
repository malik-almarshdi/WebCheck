"""Production deployment files (deploy/): they stay consistent with the code they configure."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"


def _yaml(path):
    """YAML with Compose's merge tags (!override, !reset) read as plain values. PyYAML is not a WebCheck
    dependency: these checks skip where it is missing."""
    yaml = pytest.importorskip("yaml")

    class Loader(yaml.SafeLoader):
        pass
    for tag in ("!override", "!reset"):
        Loader.add_constructor(tag, lambda loader, node: (loader.construct_sequence(node)
                                                          if isinstance(node, yaml.SequenceNode)
                                                          else loader.construct_mapping(node)
                                                          if isinstance(node, yaml.MappingNode)
                                                          else loader.construct_scalar(node)))
    return yaml.load(Path(path).read_text(), Loader=Loader)


def test_cli_secret_files_work_for_commands_that_load_settings_again(tmp_path):
    """`python -m webcheck worker` applies WEBCHECK_*_FILE in main() and again in load_settings(): the second pass
    must not refuse with "both X and X_FILE are set" (found by running the worker with Docker secrets)."""
    url = tmp_path / "url"
    url.write_text("postgresql://nobody:x@127.0.0.1:1/webcheck_demo_none\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("WEBCHECK_")}
    env.update(WEBCHECK_DATABASE_URL_FILE=str(url), WEBCHECK_ENV="development")
    r = subprocess.run([sys.executable, "-m", "webcheck", "worker", "--threads", "1"], cwd=ROOT, env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode != 0
    assert "Both WEBCHECK_DATABASE_URL and WEBCHECK_DATABASE_URL_FILE" not in r.stderr, r.stderr
    assert "cannot connect to the database" in r.stderr, r.stderr


def test_compose_files_reference_what_exists():
    compose = _yaml(DEPLOY / "docker-compose.prod.yml")
    services = compose["services"]
    assert {"proxy", "web", "worker", "migrate", "db"} <= set(services)
    assert services["worker"]["stop_grace_period"] == "75s"
    for name, svc in services.items():
        assert svc.get("read_only") is True, name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert svc.get("cap_drop") == ["ALL"], name
        assert "privileged" not in svc, name
        for secret in svc.get("secrets", []):
            assert secret in compose["secrets"], (name, secret)
        for vol in svc.get("volumes", []):
            src = vol.split(":")[0]
            if src.startswith("./") and not src.startswith("./secrets"):
                assert (DEPLOY / src).exists(), (name, src)
    # the web app has no route to the internet; only the proxy is published
    nets = compose["networks"]
    assert all(nets[n].get("internal") for n in services["web"]["networks"])
    assert [s for s, v in services.items() if v.get("ports")] == ["proxy"]
    browser = _yaml(DEPLOY / "docker-compose.browser.yml")["services"]["worker"]
    assert set(browser["cap_add"]) == {"SETUID", "SETGID", "SETPCAP", "CHOWN", "DAC_OVERRIDE", "KILL"}
    assert not any("unconfined" in o and o.startswith("seccomp") for o in browser["security_opt"])


def test_secret_file_settings_name_real_variables():
    """Every WEBCHECK_X_FILE in the deployment fills a WEBCHECK_X the code reads (or the planned monitoring token)."""
    code = "\n".join(p.read_text(errors="replace") for p in [*ROOT.glob("*.py"), *ROOT.glob("webcheck/**/*.py")])
    used = set(re.findall(r"\b(WEBCHECK_[A-Z0-9_]+)_FILE\b", "\n".join(
        p.read_text() for p in DEPLOY.rglob("*") if p.is_file() and p.suffix in (".yml", ".yaml", ".service"))))
    planned = {"WEBCHECK_MONITORING_TOKEN"}                      # read by /metrics (monitoring workstream)
    assert used and used - planned <= set(re.findall(r"WEBCHECK_[A-Z0-9_]+", code)), used


def test_seccomp_profile_is_dockers_default_plus_the_sandbox_calls():
    profile = json.loads((DEPLOY / "seccomp" / "webcheck-browser-worker.json").read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    extra = profile["syscalls"][-1]
    assert extra["action"] == "SCMP_ACT_ALLOW"
    assert set(extra["names"]) == {"unshare", "clone", "mount", "umount2", "pivot_root", "mount_setattr", "chroot"}
    assert not any(s.get("action") == "SCMP_ACT_ALLOW" and {"keyctl", "bpf", "kexec_load"} & set(s["names"])
                   and not s.get("includes") for s in profile["syscalls"])


def test_alert_rules_use_the_metric_contract():
    rules = _yaml(DEPLOY / "monitoring" / "webcheck-alerts.yml")
    exprs = " ".join(r["expr"] for g in rules["groups"] for r in g["rules"])
    for metric in ("webcheck_up", "webcheck_db_up", "webcheck_workers_live", "webcheck_queue_queued",
                   "webcheck_scans_finished_last_hour", "webcheck_info", "webcheck_backup_last_success_timestamp_seconds"):
        assert metric in exprs, metric
    backup = (DEPLOY / "scripts" / "backup.sh").read_text()
    assert "webcheck_backup_last_success_timestamp_seconds" in backup


def test_gunicorn_config_refuses_an_open_forwarded_allow_list(monkeypatch):
    import runpy
    monkeypatch.setenv("WEBCHECK_TRUST_PROXY", "1")
    monkeypatch.setenv("GUNICORN_FORWARDED_ALLOW_IPS", "*")
    with pytest.raises(ValueError, match="GUNICORN_FORWARDED_ALLOW_IPS"):
        runpy.run_path(str(DEPLOY / "gunicorn.conf.py"))
    monkeypatch.setenv("GUNICORN_FORWARDED_ALLOW_IPS", "172.31.251.10")
    conf = runpy.run_path(str(DEPLOY / "gunicorn.conf.py"))
    assert conf["forwarded_allow_ips"] == "172.31.251.10" and conf["preload_app"] is False
    assert "%(U)s" in conf["access_log_format"] and "%(r)s" not in conf["access_log_format"]   # no query strings
    monkeypatch.setenv("WEBCHECK_TRUST_PROXY", "0")
    assert runpy.run_path(str(DEPLOY / "gunicorn.conf.py"))["forwarded_allow_ips"] == "127.0.0.1,::1"


@pytest.mark.skipif(shutil.which("nft") is None or os.geteuid() != 0, reason="nft (as root) is not available")
def test_nftables_rules_parse():
    r = subprocess.run(["nft", "-c", "-f", str(DEPLOY / "egress" / "webcheck-egress.nft")],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_access_logs_never_carry_one_time_tokens():
    """/reset/<token> and /invitations/<token>: gunicorn's logger and nginx's log format redact the token."""
    import datetime
    import os
    import secrets

    from gunicorn.config import Config

    from deploy.gunicorn_logging import RedactingLogger
    token = secrets.token_urlsafe(32)

    class Req:
        method, path, query, version, headers = "GET", f"/invitations/{token}", "", (1, 1), []
        uri = path

    class Resp:
        status, sent, headers, response_length = "200 OK", 10, [], 10
    env = {"REQUEST_METHOD": "GET", "RAW_URI": Req.path, "PATH_INFO": Req.path, "QUERY_STRING": "",
           "SERVER_PROTOCOL": "HTTP/1.1", "REMOTE_ADDR": "127.0.0.1"}
    atoms = RedactingLogger(Config()).atoms(Resp(), Req(), env, datetime.timedelta(seconds=0.1))
    assert token not in atoms["U"] and token not in atoms["r"]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    conf = open(os.path.join(root, "deploy", "nginx", "nginx.conf")).read()
    assert "$webcheck_log_uri" in conf and "~^/(reset|invitations)/" in conf
    assert '"$request_method $uri' not in conf
