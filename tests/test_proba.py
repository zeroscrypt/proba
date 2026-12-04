import datetime as dt
import json
import os
import stat
import sys

import pytest

from proba import checks, cli, config, gate, report
from proba.model import ERROR, MISSING, NOT_APPLICABLE, OK, CheckResult, Finding


def cfg(**extra):
    return config.parse({"version": 1, "project": "p", "checks": {"secrets": {}}, **extra})


def ctx(tmp_path, **kw):
    (tmp_path / "t").mkdir(exist_ok=True)
    (tmp_path / "w").mkdir(exist_ok=True)
    return checks.Context(tmp_path / "t", tmp_path / "w", kw.pop("config", cfg()), **kw)


def fake_tool(tmp_path, monkeypatch, name, body):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    path = bindir / name
    path.write_text(f"#!{sys.executable}\nimport sys, os, json\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")


@pytest.mark.parametrize("bad", [
    {"cheks": {}},
    {"checks": {"sasst": {}}},
    {"checks": {"sast": {"command": "rm"}}},
    {"checks": {"sast": {"required": False}}},
    {"fail_on": "none"},
    {"timeout": -1},
    {"exceptions": [{"check": "sast", "rule": "B101"}]},
])
def test_config_rejects(bad):
    with pytest.raises(config.ConfigError):
        cfg(**bad)


def test_template_is_valid(tmp_path):
    assert cli.main(["init", str(tmp_path)]) == 0
    assert config.load(tmp_path / "proba.yaml").checks["deps"] is True
    assert cli.main(["init", str(tmp_path)]) == 2


def finding(severity="high", path="a.py"):
    return Finding("secrets", "r", severity, path, 1, "m")


@pytest.mark.parametrize("status,found,verdict", [
    (OK, [], gate.PASS),
    (OK, [finding()], gate.FAIL),
    (OK, [finding("medium")], gate.PASS),
    (OK, [finding("что-то")], gate.FAIL),
    (MISSING, [], gate.INCOMPLETE),
    (ERROR, [], gate.INCOMPLETE),
    (NOT_APPLICABLE, [], gate.INCOMPLETE),
])
def test_gate(status, found, verdict):
    assert gate.decide([CheckResult("secrets", "x", status, True, findings=found)], cfg()).verdict == verdict


def test_waiver_expires():
    waiver = {"check": "secrets", "rule": "r", "path": "*.py", "reason": "x", "approved_by": "y",
              "expires": dt.date(2027, 1, 1)}
    results = [CheckResult("secrets", "x", OK, True, findings=[finding()])]
    conf = cfg(exceptions=[waiver])
    assert gate.decide(results, conf, dt.date(2027, 1, 1)).verdict == gate.PASS
    assert gate.decide(results, conf, dt.date(2027, 1, 2)).verdict == gate.FAIL


def test_secrets_never_reach_report(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "gitleaks", """
p = sys.argv[sys.argv.index('--report-path') + 1]
json.dump([{'RuleID': 'key', 'File': 'a', 'StartLine': 2, 'Description': 'Key',
            'Secret': 'TOPSECRET', 'Match': 'TOPSECRET'}], open(p, 'w'))
sys.exit(10)""")
    c = ctx(tmp_path)
    result = checks.run_check("secrets", c)
    assert result.status == OK and result.findings[0].severity == "critical"
    decision = gate.decide([result], c.config)
    meta = {"project": "p", "time": "t", "mode": "m", "commit": "c", "fail_on": "high",
            "exclude": [], "local_configs": []}
    report.write(tmp_path / "out", meta, [result], decision)
    for path in (tmp_path / "out").iterdir():
        assert "TOPSECRET" not in path.read_text()


@pytest.mark.parametrize("body", ["sys.exit(3)", "print('not json')", "print(json.dumps({'x': 1}))"])
def test_broken_tool_is_error(tmp_path, monkeypatch, body):
    fake_tool(tmp_path, monkeypatch, "bandit", body)
    c = ctx(tmp_path, config=cfg(checks={"sast": {}}))
    (c.target / "a.py").write_text("x = 1\n")
    assert checks.run_check("sast", c).status == ERROR


def test_environment_drops_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("API_TOKEN", "x")
    assert "API_TOKEN" not in checks.environment(ctx(tmp_path))


def test_planted_binary_is_ignored(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "gitleaks", "sys.exit(0)")
    assert checks.find_tool("gitleaks", tmp_path) is None


def test_offline_deps_needs_fresh_database(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "osv-scanner", "print('{\"results\": []}')")
    conf = cfg(checks={"deps": {}})
    assert checks.run_check("deps", ctx(tmp_path, config=conf)).status == ERROR
    db = tmp_path / "db" / "PyPI"
    db.mkdir(parents=True)
    (db / "all.zip").write_bytes(b"")
    c = ctx(tmp_path, config=conf, db_dir=tmp_path / "db")
    assert checks.run_check("deps", c).status == OK
    os.utime(db / "all.zip", (0, 0))
    assert checks.run_check("deps", c).status == ERROR


def test_deps_parsing_online(tmp_path, monkeypatch):
    fake_tool(tmp_path, monkeypatch, "osv-scanner", """
assert '--offline' not in sys.argv
print(json.dumps({'results': [{'source': {'path': 'r.txt'}, 'packages': [
  {'package': {'name': 'a', 'version': '1'}, 'groups': [{'ids': ['MAL-1'], 'max_severity': ''}]}]}]}))
sys.exit(1)""")
    result = checks.run_check("deps", ctx(tmp_path, config=cfg(checks={"deps": {}}), offline=False))
    assert [f.severity for f in result.findings] == ["critical"]


def test_end_to_end_with_real_pytest(tmp_path):
    project = tmp_path / "prod"
    project.mkdir()
    (project / "test_x.py").write_text("def test_x():\n    assert False\n")
    (project / "proba.yaml").write_text("version: 1\nproject: demo\nchecks:\n  tests: {}\n")
    out = tmp_path / "out"
    args = ["run", str(project), "--out", str(out), "--test-python", sys.executable]
    assert cli.main(args) == 1
    (project / "test_x.py").write_text("def test_x():\n    assert True\n")
    assert cli.main(args) == 0
    assert json.loads((out / "report.json").read_text())["verdict"] == "PASS"
    assert not list(project.rglob("__pycache__"))


def test_markdown_escapes_untrusted_text():
    text = report._md("<script>|[x](y)")
    assert "<script>" not in text and "\\|" in text


def test_clean_strips_control_and_bidi():
    from proba.model import clean
    assert clean("a\x1b\u202eb\nc") == "a b c"
