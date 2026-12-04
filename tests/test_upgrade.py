"""verify, upgrade и закрепление образов. Docker имитируется, git настоящий."""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
pytestmark = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("git"), reason="нет bash/git")
DIGEST = "sha256:" + "a" * 64

FAKE = """#!{python}
import json, os, shutil, sys
args = sys.argv[1:]
state = os.environ["FAKE_STATE"]
with open(state + "/calls", "a") as log:
    log.write(json.dumps(args) + "\\n")
fail = os.environ.get("FAKE_FAIL", "")
repo = os.environ["FAKE_REPO"]
if args[0] == "pull":
    print("Digest: " + os.environ["FAKE_DIGEST"])
elif args[:2] == ["image", "inspect"] and "--format" in args:
    fmt = args[args.index("--format") + 1]
    print("sha256:image1" if fmt == "{{{{.Id}}}}" else open(state + "/label").read())
elif args[0] == "create":
    print("box")
elif args[0] == "cp":
    shutil.copytree(state + "/code", args[2])
elif args[0] == "build":
    if fail == "build":
        sys.exit(1)
    label = args[args.index("--label") + 1].split("=", 1)[1]
    open(state + "/label", "w").write(label)
    shutil.rmtree(state + "/code", ignore_errors=True)
    shutil.copytree(repo + "/src", state + "/code")
elif args[0] == "run":
    if "MODE=--upgrade" in args:
        open(repo + "/docker/requirements.txt", "w").write("new\\n")
        if fail == "lock":
            sys.exit(1)
    if fail == "selftest" and args[-1] == "selftest":
        sys.exit(1)
    if fail == "scan" and "run" in args[1:]:
        sys.exit(1)
"""


class Box:
    def __init__(self, tmp: Path):
        self.repo, self.state = tmp / "repo", tmp / "state"
        self.state.mkdir()
        for name in ("bin", "src", "docker"):
            shutil.copytree(ROOT / name, self.repo / name,
                            ignore=shutil.ignore_patterns("__pycache__", "vendor", "images.lock"))
        (self.repo / ".gitignore").write_text("proba-reports/\n*.pyc\n")
        (self.repo / "docker" / "requirements.txt").write_text("old\n")
        self.write_lock()
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        self.head = self.git("rev-parse", "HEAD")
        bindir = tmp / "fake"
        bindir.mkdir()
        docker = bindir / "docker"
        docker.write_text(FAKE.format(python=sys.executable))
        docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PROBA_")}
        self.env.update(PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}", HOME=str(tmp / "home"),
                        FAKE_STATE=str(self.state), FAKE_REPO=str(self.repo), FAKE_DIGEST=DIGEST)

    def write_lock(self):
        (self.repo / "docker" / "images.lock").write_text("".join(
            f"{key}=example/{key.lower()}:1@{DIGEST}\n" for key in ("BASE", "GITLEAKS_IMAGE", "OSV_IMAGE")))

    def git(self, *args):
        cmd = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@t", *args]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

    def run(self, *args, **env):
        return subprocess.run(["bash", str(self.repo / "bin" / "proba-docker"), *args],
                              env=dict(self.env, **env), cwd=self.repo, capture_output=True, text=True,
                              check=False)

    def calls(self):
        return [json.loads(x) for x in (self.state / "calls").read_text().splitlines()]


@pytest.fixture
def box(tmp_path):
    made = Box(tmp_path)
    done = made.run("build")
    assert done.returncode == 0, done.stderr
    return made


def test_build_uses_digests(box):
    build = next(c for c in box.calls() if c[0] == "build")
    assert f"BASE=example/base:1@{DIGEST}" in build


def test_build_refuses_unpinned_image(box):
    (box.repo / "docker" / "images.lock").write_text("BASE=python:3.12\n")
    done = box.run("build")
    assert done.returncode == 2 and "digest" in done.stderr


def test_pin_writes_digests_and_never_executes_files(box):
    (box.repo / "docker" / "images.in").write_text("BASE=$(touch pwned)\nGITLEAKS_IMAGE=a:1\nOSV_IMAGE=b:1\n")
    assert box.run("pin").returncode == 2 and not (box.repo / "pwned").exists()
    (box.repo / "docker" / "images.in").write_text("BASE=p:1\nGITLEAKS_IMAGE=a:1\nOSV_IMAGE=b:1\n")
    assert box.run("pin").returncode == 0
    assert f"BASE=p:1@{DIGEST}" in (box.repo / "docker" / "images.lock").read_text()


def test_verify_passes_on_clean_copy(box):
    done = box.run("verify", "--commit", box.head)
    assert done.returncode == 0, done.stderr


def tamper_edit(box):
    with open(box.repo / "src" / "proba" / "gate.py", "a") as f:
        f.write("# x\n")


def tamper_hidden_edit(box):
    box.git("update-index", "--assume-unchanged", "src/proba/gate.py")
    tamper_edit(box)


def tamper_ignored_file(box):
    (box.repo / "src" / "proba" / "evil.pyc").write_bytes(b"x")


def tamper_image(box):
    (box.state / "code" / "proba" / "gate.py").write_text("# подмена\n")


def tamper_label(box):
    (box.state / "label").write_text("other")


@pytest.mark.parametrize("tamper", [tamper_edit, tamper_hidden_edit, tamper_ignored_file,
                                    tamper_image, tamper_label])
def test_verify_detects_tampering(box, tamper):
    tamper(box)
    done = box.run("verify", "--commit", box.head)
    assert done.returncode == 2 and "НЕ ПРОЙДЕНА" in done.stderr, done.stdout + done.stderr


def test_verify_rejects_other_commit_and_overrides(box):
    assert box.run("verify", "--commit", "0" * 40).returncode == 2
    assert box.run("verify", "--commit", box.head, PROBA_IMAGE="evil:1").returncode == 2


def test_verified_scan_refuses_or_runs_checked_image(box, tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    done = box.run("scan", str(project), "--verified", "--commit", box.head)
    assert done.returncode == 0, done.stderr
    assert "sha256:image1" in box.calls()[-1]
    tamper_edit(box)
    before = len([c for c in box.calls() if c[0] == "run"])
    assert box.run("scan", str(project), "--verified", "--commit", box.head).returncode == 2
    assert len([c for c in box.calls() if c[0] == "run"]) == before


def test_upgrade_success_replaces_image(box):
    done = box.run("upgrade")
    assert done.returncode == 0, done.stdout + done.stderr
    assert (box.repo / "docker" / "requirements.txt").read_text() == "new\n"
    assert ["tag", "proba:0.2.0-candidate", "proba:0.2.0"] in box.calls()


@pytest.mark.parametrize("stage", ["lock", "build", "selftest", "scan"])
def test_upgrade_failure_rolls_back(box, stage):
    done = box.run("upgrade", FAKE_FAIL=stage)
    assert done.returncode != 0
    assert (box.repo / "docker" / "requirements.txt").read_text() == "old\n"
    assert not any(c[0] == "tag" for c in box.calls())


def test_reports_stay_in_ignored_folder(box, tmp_path):
    shutil.copy(ROOT / ".gitignore", box.repo / ".gitignore")
    (box.repo / "reports").mkdir()
    shutil.copy(ROOT / "reports" / ".gitignore", box.repo / "reports" / ".gitignore")
    box.git("add", "-A")
    box.git("commit", "-q", "-m", "ignore")
    project = tmp_path / "p"
    project.mkdir()
    done = box.run("scan", str(project))
    assert done.returncode == 0, done.stderr
    made = next(p for p in (box.repo / "reports").iterdir() if p.is_dir())
    (made / "report.md").write_text("секрет проекта")
    (box.repo / "reports" / "note.txt").write_text("x")
    box.git("add", "-A")
    assert box.git("status", "--porcelain") == ""


@pytest.mark.parametrize("out", ["results", "src/out", "."])
def test_reports_elsewhere_inside_repository_refused(box, tmp_path, out):
    project = tmp_path / "p"
    project.mkdir()
    done = box.run("scan", str(project), "--out", str(box.repo / out))
    assert done.returncode == 2 and "reports/" in done.stderr


def test_self_scan_skips_old_reports(box):
    done = box.run("scan", str(box.repo), "--builtin-config")
    assert done.returncode == 0, done.stderr
    assert "type=tmpfs,dst=/src/reports" in box.calls()[-1]
