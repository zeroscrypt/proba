"""Командная строка: init, doctor, prepare, run."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from proba import __version__, checks, config, gate, report, selftest

_LOCAL_CONFIGS = (".gitleaks.toml", ".gitleaksignore", ".bandit", "ruff.toml", ".ruff.toml",
                  "pyproject.toml", "osv-scanner.toml", ".semgrepignore", ".checkov.yaml", ".checkov.yml")


def _commit(target: Path) -> str:
    git = checks.find_tool("git", target)
    if not git or not (target / ".git").exists():
        return "неизвестен"
    base = [git, "-c", "core.fsmonitor=false", "-c", f"safe.directory={target}", "-C", str(target)]
    try:
        head = subprocess.run(base + ["rev-parse", "HEAD"], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "неизвестен"
    return head.stdout.strip() if head.returncode == 0 else "неизвестен"


def cmd_init(args) -> int:
    path = Path(args.path) / "proba.yaml"
    if path.exists():
        print(f"{path} уже существует", file=sys.stderr)
        return 2
    name = json.dumps(Path(args.path).resolve().name, ensure_ascii=False)
    path.write_text(config.TEMPLATE.format(project=name), encoding="utf-8")
    print(f"Создан {path}")
    return 0


def cmd_doctor(args) -> int:
    target = Path(args.path).resolve()
    names = sorted({n for candidates, _ in checks.REGISTRY.values() for n in candidates} | {"git"})
    for name in names:
        print(f"{name:12} {checks.find_tool(name, target) or shutil.which(name) or 'НЕ НАЙДЕН'}")
    if args.db_dir:
        age = checks.database_age_days(Path(args.db_dir))
        print("База OSV:", "не найдена" if age is None else f"возраст {age:.1f} дн.")
    return 0


def cmd_prepare(args) -> int:
    """Онлайн-шаг: скачать базы OSV для экосистем проекта, чтобы потом работать офлайн."""
    target, db = Path(args.path).resolve(), Path(args.db_dir).resolve()
    exe = checks.find_tool("osv-scanner", target)
    if not exe:
        print("osv-scanner не установлен", file=sys.stderr)
        return 2
    db.mkdir(parents=True, exist_ok=True)
    cfg = config.Config(project="prepare", checks={"deps": True})
    with tempfile.TemporaryDirectory() as work:
        ctx = checks.Context(target, Path(work), cfg, offline=False, db_dir=db)
        try:
            done = checks.execute(ctx, [exe, "scan", "source", "--recursive", "--offline-vulnerabilities",
                                        "--download-offline-databases", str(target)], (0, 1, 128))
        except checks.ToolFailed as exc:
            print(f"Не удалось подготовить базу: {exc}", file=sys.stderr)
            return 2
    if done.returncode == 128:
        print("Файлы зависимостей не найдены: скачивать нечего")
        return 0
    print(f"База сохранена в {db}")
    return 0


def cmd_run(args) -> int:
    target = Path(args.path).resolve()
    if not target.is_dir():
        print(f"Нет каталога {target}", file=sys.stderr)
        return 2
    path = Path(args.config) if args.config else target / "proba.yaml"
    use_builtin = args.builtin_config or (args.default_if_missing and not args.config and not path.exists())
    try:
        cfg = config.builtin(args.name or target.name) if use_builtin else config.load(path)
    except config.ConfigError as exc:
        print(f"Ошибка конфигурации: {exc}", file=sys.stderr)
        return 2
    if use_builtin:
        print("Используются встроенные настройки proba")
    offline = not args.online
    results = []
    with tempfile.TemporaryDirectory() as work:
        ctx = checks.Context(target, Path(work).resolve(), cfg, offline=offline,
                             db_dir=Path(args.db_dir).resolve() if args.db_dir else None,
                             test_python=args.test_python)
        for name in cfg.checks:
            result = checks.run_check(name, ctx)
            results.append(result)
            print(f"{name:16} {result.status:15} находок: {len(result.findings):<4} {result.detail}")
    decision = gate.decide(results, cfg)
    meta = {"project": cfg.project, "time": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "mode": "офлайн" if offline else "онлайн",
            "config": "встроенная" if use_builtin else "файл", "commit": _commit(target), "fail_on": cfg.fail_on,
            "exclude": cfg.exclude,
            "local_configs": [n for n in _LOCAL_CONFIGS if (target / n).exists()]}
    out = Path(args.out).resolve()
    try:
        report.write(out, meta, results, decision)
    except OSError as exc:
        print(f"Не удалось записать отчёт: {exc}", file=sys.stderr)
        return 2
    print(f"\nИтог: {decision.verdict}. Блокирующих находок: {len(decision.blocking)}. Отчёты: {out}")
    for problem in decision.problems:
        print(f"  не проверено: {problem}")
    return gate.EXIT_CODES[decision.verdict]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proba", description="Проверки качества и безопасности продукта")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path", nargs="?", default=".", help="каталог проекта")
        p.set_defaults(func=func)
        return p

    add("init", cmd_init, "создать proba.yaml")
    add("doctor", cmd_doctor, "что установлено").add_argument("--db-dir")
    add("prepare", cmd_prepare, "скачать базы для офлайна").add_argument("--db-dir", required=True)
    run = add("run", cmd_run, "запустить проверки")
    run.add_argument("--config", help="конфигурация вне проекта (для недоверенных репозиториев)")
    run.add_argument("--builtin-config", action="store_true", help="игнорировать proba.yaml проекта")
    run.add_argument("--default-if-missing", action="store_true",
                     help="встроенные настройки, если нет proba.yaml")
    run.add_argument("--name", help="имя проекта для встроенных настроек")
    run.add_argument("--online", action="store_true", help="разрешить запросы к внешним базам")
    run.add_argument("--db-dir", help="каталог локальной базы OSV")
    run.add_argument("--out", default="proba-reports", help="каталог отчётов")
    run.add_argument("--test-python", default="python3", help="интерпретатор окружения продукта")
    own = sub.add_parser("selftest", help="проверить, что сканеры действительно находят проблемы")
    own.set_defaults(func=lambda _args: selftest.run(main))
    args = parser.parse_args(argv)
    return args.func(args)
