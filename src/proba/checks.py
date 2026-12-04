"""Адаптеры внешних инструментов.

Правило для всех: любой неожиданный код возврата или неразборчивый вывод - это
ERROR, а не «находок нет».
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from proba.config import Config
from proba.model import ERROR, MISSING, NOT_APPLICABLE, OK, CheckResult, Finding

RULES_DIR = Path(__file__).parent / "rules"
_ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "VIRTUAL_ENV",
             "SSL_CERT_FILE", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")


@dataclass
class Context:
    target: Path
    work: Path  # временный каталог вне проверяемого проекта
    config: Config
    offline: bool = True
    db_dir: Path | None = None
    test_python: str = "python3"


class ToolFailed(Exception):
    pass


class NotApplicable(Exception):
    pass


def find_tool(name: str, target: Path) -> str | None:
    found = shutil.which(name)
    if not found:
        return None
    resolved = Path(found).absolute()
    # исполняемый файл, подложенный внутрь проверяемого проекта, не запускаем
    if resolved.is_relative_to(target) and name != "python3":
        return None
    return str(resolved)


def environment(ctx: Context) -> dict[str, str]:
    """Только нужные переменные: токены и пароли из окружения инструментам не передаются."""
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE="1", SEMGREP_SEND_METRICS="off", NO_COLOR="1")
    if ctx.db_dir:
        env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(ctx.db_dir)
    return env


def execute(ctx: Context, argv: list[str], ok_codes: tuple[int, ...], cwd: Path | None = None):
    try:
        done = subprocess.run(argv, cwd=cwd or ctx.work, env=environment(ctx), capture_output=True,
                              text=True, errors="replace", timeout=ctx.config.timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ToolFailed(f"превышено время {ctx.config.timeout} с") from None
    except OSError as exc:
        raise ToolFailed(str(exc)) from None
    if done.returncode not in ok_codes:
        # вывод инструмента не копируем: в нём могут быть фрагменты кода и секреты
        raise ToolFailed(f"код возврата {done.returncode}; запустите инструмент вручную для диагностики")
    return done


def load_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise ToolFailed("вывод не является JSON") from None


def relative(ctx: Context, path: str) -> str:
    p = Path(path)
    if p.is_absolute() and p.is_relative_to(ctx.target):
        return p.relative_to(ctx.target).as_posix()
    return p.as_posix()


def lint(ctx: Context, exe: str) -> list[Finding]:
    out = execute(ctx, [exe, "check", "--output-format=json", "--no-fix", "--no-cache",
                        str(ctx.target)], (0, 1)).stdout
    return [Finding("lint", i.get("code") or "syntax", "low" if i.get("code") else "high",
                    relative(ctx, i["filename"]), (i.get("location") or {}).get("row", 0), i["message"])
            for i in load_json(out)]


def sast(ctx: Context, exe: str) -> list[Finding]:
    if not any(ctx.target.rglob("*.py")):
        raise NotApplicable("файлы Python не найдены")
    skip = ",".join(str(ctx.target / d) for d in (".git", ".venv", "venv", "node_modules", "dist", "build"))
    argv = [exe, "-r", str(ctx.target), "-f", "json", "-q", "--ignore-nosec", "-x", skip]
    data = load_json(execute(ctx, argv, (0, 1)).stdout)
    if data.get("errors"):
        raise ToolFailed(f"не разобрано файлов: {len(data['errors'])}")
    return [Finding("sast", i["test_id"], i["issue_severity"].lower(), relative(ctx, i["filename"]),
                    i.get("line_number", 0), i["issue_text"]) for i in data["results"]]


_SEMGREP_LEVEL = {"error": "high", "warning": "medium", "info": "low"}


def rules(ctx: Context, exe: str) -> list[Finding]:
    argv = [exe, "scan", "--config", str(RULES_DIR), "--json", "--quiet", "--disable-nosem"]
    if Path(exe).name == "semgrep":
        argv += ["--metrics=off", "--disable-version-check"]
    data = load_json(execute(ctx, argv + [str(ctx.target)], (0, 1)).stdout)
    if data.get("errors"):
        raise ToolFailed(f"ошибок анализа: {len(data['errors'])}")
    result = []
    for i in data["results"]:
        level = str(i["extra"].get("severity", "")).lower()
        result.append(Finding("rules", i["check_id"].rsplit(".", 1)[-1], _SEMGREP_LEVEL.get(level, level),
                              relative(ctx, i["path"]), i["start"]["line"], i["extra"].get("message", "")))
    return result


def _gitleaks(ctx: Context, exe: str, check: str, mode: str) -> list[Finding]:
    report = ctx.work / f"{check}.json"
    execute(ctx, [exe, mode, str(ctx.target), "--report-format", "json", "--report-path", str(report),
                  "--redact", "--no-banner", "--exit-code", "10", "--ignore-gitleaks-allow"], (0, 10))
    if not report.is_file():
        raise ToolFailed("отчёт не создан")
    data = load_json(report.read_text(encoding="utf-8")) or []
    # поля Secret и Match намеренно не читаются
    return [Finding(check, i["RuleID"], "critical", relative(ctx, i.get("File", "")),
                    i.get("StartLine", 0), i.get("Description", "возможный секрет")
                    + (f" (коммит {i['Commit'][:12]})" if i.get("Commit") else "")) for i in data]


def secrets(ctx: Context, exe: str) -> list[Finding]:
    return _gitleaks(ctx, exe, "secrets", "dir")


def secrets_history(ctx: Context, exe: str) -> list[Finding]:
    if not (ctx.target / ".git").exists():
        raise NotApplicable("это не git-репозиторий")
    if (ctx.target / ".git" / "shallow").exists():
        raise ToolFailed("неполная история git (shallow clone)")
    return _gitleaks(ctx, exe, "secrets-history", "git")


def _cvss_level(score: str) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "high"
    return "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"


def database_age_days(db_dir: Path) -> float | None:
    """Возраст самой старой локальной базы OSV в днях."""
    times = [p.stat().st_mtime for p in db_dir.rglob("all.zip")]
    return (time.time() - min(times)) / 86400 if times else None


def deps(ctx: Context, exe: str) -> list[Finding]:
    argv = [exe, "scan", "source", "--recursive", "--format", "json"]
    if ctx.offline:
        if not ctx.db_dir:
            raise ToolFailed("офлайн-режим: укажите --db-dir с локальной базой")
        age = database_age_days(ctx.db_dir)
        if age is None:
            raise ToolFailed("офлайн-режим: локальная база не найдена, выполните proba prepare")
        if age > ctx.config.max_db_age_days:
            raise ToolFailed(f"локальная база устарела: {age:.0f} дн.")
        argv.append("--offline")
    done = execute(ctx, argv + [str(ctx.target)], (0, 1, 128))
    if done.returncode == 128:
        raise NotApplicable("не найдены файлы зависимостей, которые умеет читать osv-scanner")
    result = []
    for source in load_json(done.stdout).get("results") or []:
        path = relative(ctx, source["source"]["path"])
        for item in source.get("packages", []):
            package = item["package"]
            for group in item.get("groups", []):
                ident = group["ids"][0]
                level = "critical" if ident.startswith("MAL-") else _cvss_level(group.get("max_severity"))
                result.append(Finding("deps", ident, level, path, 0,
                                      f"{package['name']} {package.get('version', '?')}: известная уязвимость"))
    if done.returncode == 1 and not result:
        raise ToolFailed("инструмент сообщил об уязвимостях, но они не разобраны")
    return result


def iac(ctx: Context, exe: str) -> list[Finding]:
    argv = [exe, "-d", str(ctx.target), "-o", "json", "--quiet", "--skip-download"]
    data = load_json(execute(ctx, argv, (0, 1)).stdout)
    reports = data if isinstance(data, list) else [data]
    if all("results" not in r for r in reports):
        raise NotApplicable("файлы инфраструктуры не найдены")
    result = []
    for report in reports:
        summary = report.get("summary") or {}
        if summary.get("parsing_errors"):
            raise ToolFailed("часть файлов не разобрана")
        for i in (report.get("results") or {}).get("failed_checks", []):
            result.append(Finding("iac", i["check_id"], str(i.get("severity") or "high").lower(),
                                  i.get("file_path", "").lstrip("/"),
                                  (i.get("file_line_range") or [0])[0], i.get("check_name", "")))
    return result


def tests(ctx: Context, exe: str) -> list[Finding]:
    junit = ctx.work / "junit.xml"
    done = execute(ctx, [exe, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}"],
                   (0, 1, 5), cwd=ctx.target)
    if done.returncode == 5:
        raise ToolFailed("тесты не найдены")
    if not junit.is_file():
        raise ToolFailed("pytest не создал отчёт (установлен ли он в окружении продукта?)")
    # отчёт пишется кодом проверяемого проекта: объявления сущностей не принимаем
    text = junit.read_text(encoding="utf-8", errors="replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ToolFailed("отчёт pytest содержит DTD")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ToolFailed("отчёт pytest повреждён") from None
    result = []
    for case in root.iter("testcase"):
        if case.find("failure") is not None or case.find("error") is not None:
            name = f"{case.get('classname', '')}::{case.get('name', '')}"
            result.append(Finding("tests", name, "high", case.get("file", ""), 0, "тест не пройден"))
    if done.returncode == 1 and not result:
        raise ToolFailed("pytest завершился с ошибкой без списка тестов")
    return result


# проверка -> (подходящие исполняемые файлы, адаптер)
REGISTRY: dict[str, tuple[tuple[str, ...], Callable[[Context, str], list[Finding]]]] = {
    "lint": (("ruff",), lint),
    "tests": (("python3",), tests),
    "sast": (("bandit",), sast),
    "rules": (("opengrep", "semgrep"), rules),
    "secrets": (("gitleaks",), secrets),
    "secrets-history": (("gitleaks",), secrets_history),
    "deps": (("osv-scanner",), deps),
    "iac": (("checkov",), iac),
}


def run_check(name: str, ctx: Context) -> CheckResult:
    candidates, adapter = REGISTRY[name]
    required = ctx.config.checks[name]
    if name == "tests":
        candidates = (ctx.test_python,)
    for candidate in candidates:
        exe = find_tool(candidate, ctx.target) if name != "tests" else shutil.which(candidate)
        if exe:
            break
    else:
        return CheckResult(name, "/".join(candidates), MISSING, required, "инструмент не установлен")
    tool = Path(exe).name
    try:
        return CheckResult(name, tool, OK, required, findings=adapter(ctx, exe))
    except NotApplicable as exc:
        return CheckResult(name, tool, NOT_APPLICABLE, required, str(exc))
    except ToolFailed as exc:
        return CheckResult(name, tool, ERROR, required, str(exc))
    except Exception as exc:  # noqa: BLE001 - неизвестный формат вывода не должен выглядеть как успех
        return CheckResult(name, tool, ERROR, required, f"не удалось разобрать вывод: {type(exc).__name__}")
