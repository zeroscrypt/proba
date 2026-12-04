"""Самопроверка: во временном проекте с заложенными проблемами каждый сканер обязан что-то найти."""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

# проверка -> правила, которые обязаны сработать (пусто: достаточно любой находки)
EXPECTED: dict[str, set[str]] = {
    "sast": {"B501", "B602"},
    "rules": {"proba-subprocess-shell", "proba-tls-verify-disabled"},
    "secrets": set(),
    "secrets-history": set(),
    "deps": set(),
}

_APP = """import subprocess
import requests


def run(cmd):
    subprocess.run(cmd, shell=True)


def fetch(url):
    return requests.get(url, verify=False)
"""


def create_project(root: Path) -> None:
    (root / "app.py").write_text(_APP, encoding="utf-8")
    (root / "requirements.txt").write_text("PyYAML==5.3\n", encoding="utf-8")
    # одноразовый ключ, создаётся заново и удаляется вместе с каталогом
    subprocess.run(["openssl", "genrsa", "-out", str(root / "test_key.pem"), "2048"],
                   check=True, capture_output=True)
    git = ["git", "-C", str(root), "-c", "user.name=proba", "-c", "user.email=proba@localhost",
           "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "selftest"]):
        subprocess.run(git + args, check=True, capture_output=True)


def evaluate(report: dict) -> list[tuple[str, bool, str]]:
    checks = {c["check"]: c for c in report["checks"]}
    rows = []
    for name, expected in EXPECTED.items():
        check = checks.get(name)
        if not check or check["status"] != "ok":
            detail = f"не отработала: {check['detail']}" if check else "не запускалась"
            rows.append((name, False, detail))
            continue
        found = {f["rule"] for f in check["findings"]}
        missed = sorted(expected - found)
        if missed or not found:
            rows.append((name, False, "не нашла: " + (", ".join(missed) or "ничего")))
        else:
            rows.append((name, True, f"находок: {len(check['findings'])}"))
    return rows


def run(scan) -> int:
    """scan(аргументы командной строки) -> код возврата."""
    with tempfile.TemporaryDirectory() as tmp:
        project, out = Path(tmp) / "canary", Path(tmp) / "out"
        project.mkdir()
        create_project(project)
        scan(["run", str(project), "--builtin-config", "--online", "--name", "canary", "--out", str(out)])
        rows = evaluate(json.loads((out / "report.json").read_text(encoding="utf-8")))
    print("\nСамопроверка:")
    for name, passed, detail in rows:
        print(f"  {'OK  ' if passed else 'СБОЙ'} {name:16} {detail}")
    return 0 if all(passed for _, passed, _ in rows) else 1
