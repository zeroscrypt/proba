"""Обёртка proba-docker и встроенные настройки. Настоящий Docker здесь не запускается."""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from proba import cli

SCRIPT = Path(__file__).parent.parent / "bin" / "proba-docker"
needs_shell = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("git"), reason="нет bash/git")


def run_wrapper(tmp_path, *args, code=0):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "docker.log"
    docker = bindir / "docker"
    docker.write_text(f"""#!{sys.executable}
import sys, json
if sys.argv[1] == 'run':
    open({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))
    sys.exit({code})
""")
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}", HOME=str(tmp_path / "home"))
    done = subprocess.run(["bash", str(SCRIPT), *args], env=env, cwd=tmp_path, capture_output=True,
                          text=True, check=False)
    return done, json.loads(log.read_text()) if log.exists() else None


@needs_shell
def test_folder_scan_is_isolated_and_keeps_exit_code(tmp_path):
    project = tmp_path / "my project"
    project.mkdir()
    done, argv = run_wrapper(tmp_path, "scan", str(project), code=1)
    assert done.returncode == 1, done.stderr
    assert argv[argv.index("--network") + 1] == "none"
    assert "--read-only" in argv and "--default-if-missing" in argv and "--online" not in argv
    assert f"type=bind,src={project.resolve()},dst=/src,readonly" in argv


@needs_shell
def test_repository_scan_ignores_its_config_and_cleans_up(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    done, argv = run_wrapper(tmp_path, "scan", f"file://{repo}", "--online")
    assert done.returncode == 0, done.stderr
    assert "--builtin-config" in argv and argv[argv.index("--network") + 1] == "bridge"
    assert not list((tmp_path / "home" / ".proba" / "tmp").iterdir())


@needs_shell
@pytest.mark.parametrize("args", [["scan"], ["scan", "/нет/такой"], ["scan", "--online"]])
def test_wrapper_rejects_bad_input(tmp_path, args):
    done, argv = run_wrapper(tmp_path, *args)
    assert done.returncode == 2 and argv is None


@pytest.mark.parametrize("flag", ["--builtin-config", "--default-if-missing"])
def test_builtin_config(tmp_path, monkeypatch, flag):
    monkeypatch.setenv("PATH", str(tmp_path))  # инструментов нет
    project = tmp_path / "p"
    project.mkdir()
    out = tmp_path / "out"
    assert cli.main(["run", str(project), flag, "--name", "demo", "--out", str(out)]) == 2
    data = json.loads((out / "report.json").read_text())
    assert data["meta"]["config"] == "встроенная" and data["verdict"] == "INCOMPLETE"
