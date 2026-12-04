"""Чтение и строгая проверка proba.yaml.

Конфигурация лежит в репозитории продукта и считается недоверенной: в ней нельзя
задать команды, а неизвестные ключи являются ошибкой (опечатка не должна молча
отключать проверку).
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from proba.model import SEVERITIES

CHECKS = ("lint", "tests", "sast", "rules", "secrets", "secrets-history", "deps", "iac")
DEFAULT_CHECKS = ("lint", "sast", "rules", "secrets", "deps")
DEFAULT_EXCLUDE = (".git/*", ".venv/*", "venv/*", "node_modules/*", "dist/*", "build/*", "proba-reports/*")


class ConfigError(Exception):
    pass


@dataclass
class Waiver:
    check: str
    rule: str
    path: str
    reason: str
    approved_by: str
    expires: dt.date


@dataclass
class Config:
    project: str
    checks: dict[str, bool]  # имя проверки -> обязательна ли
    fail_on: str = "high"
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE))
    waivers: list[Waiver] = field(default_factory=list)
    timeout: int = 900
    max_db_age_days: int = 7


def _only(mapping: object, allowed: set[str], where: str) -> dict:
    if not isinstance(mapping, dict):
        raise ConfigError(f"{where}: ожидается набор ключей")
    unknown = sorted(str(k) for k in set(mapping) - allowed)
    if unknown:
        raise ConfigError(f"{where}: неизвестные ключи: {', '.join(unknown)}")
    return mapping


def _positive(value: object, where: str) -> int:
    if type(value) is not int or value <= 0:
        raise ConfigError(f"{where}: нужно целое число больше нуля")
    return value


def _waiver(raw: object, index: int) -> Waiver:
    where = f"exceptions[{index}]"
    keys = {"check", "rule", "path", "reason", "approved_by", "expires"}
    item = _only(raw, keys, where)
    missing = sorted(k for k in keys if not item.get(k))
    if missing:
        raise ConfigError(f"{where}: не заполнено: {', '.join(missing)}")
    if item["check"] not in CHECKS:
        raise ConfigError(f"{where}: неизвестная проверка {item['check']}")
    if type(item["expires"]) is not dt.date:
        raise ConfigError(f"{where}: expires должен быть датой ГГГГ-ММ-ДД")
    return Waiver(**{k: item[k] if k == "expires" else str(item[k]) for k in keys})


def parse(data: object) -> Config:
    top = _only(data, {"version", "project", "checks", "fail_on", "exclude", "exceptions",
                       "timeout", "max_db_age_days"}, "proba.yaml")
    if top.get("version") != 1:
        raise ConfigError("version: поддерживается только 1")
    if not top.get("project"):
        raise ConfigError("project: не заполнено")

    raw_checks = top.get("checks", {name: {} for name in DEFAULT_CHECKS})
    raw_checks = _only(raw_checks, set(CHECKS), "checks")
    checks: dict[str, bool] = {}
    for name, options in raw_checks.items():
        options = _only(options if options is not None else {}, {"required"}, f"checks.{name}")
        required = options.get("required", True)
        if type(required) is not bool:
            raise ConfigError(f"checks.{name}.required: true или false")
        checks[name] = required
    if not any(checks.values()):
        raise ConfigError("checks: нужна хотя бы одна обязательная проверка")

    fail_on = top.get("fail_on", "high")
    if fail_on not in SEVERITIES:
        raise ConfigError(f"fail_on: одно из {', '.join(SEVERITIES)}")
    exclude = top.get("exclude", [])
    if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
        raise ConfigError("exclude: список шаблонов путей")
    exceptions = top.get("exceptions") or []
    if not isinstance(exceptions, list):
        raise ConfigError("exceptions: ожидается список")

    return Config(
        project=str(top["project"]),
        checks=checks,
        fail_on=fail_on,
        exclude=list(DEFAULT_EXCLUDE) + exclude,
        waivers=[_waiver(x, i) for i, x in enumerate(exceptions)],
        timeout=_positive(top.get("timeout", 900), "timeout"),
        max_db_age_days=_positive(top.get("max_db_age_days", 7), "max_db_age_days"),
    )


def load(path: Path) -> Config:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"нет файла {path}. Создайте его командой: proba init") from None
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: {exc}") from None
    return parse(data)


def builtin(project: str) -> Config:
    """Настройки по умолчанию: для проектов без proba.yaml и чужих репозиториев."""
    return Config(project=project, checks={"lint": False, "sast": True, "rules": True,
                                           "secrets": True, "secrets-history": True, "deps": True})


TEMPLATE = """\
version: 1
project: {project}

# Минимальный уровень находки, который проваливает проверку: low | medium | high | critical
fail_on: high

# required: true - если проверка не смогла отработать, результат НЕ считается успешным
checks:
  lint: {{required: false}}
  sast: {{}}
  rules: {{}}
  secrets: {{}}
  secrets-history: {{}}
  deps: {{}}
  # tests: {{}}      # запускает код продукта; включайте только на изолированном стенде
  # iac: {{}}

# Дополнительные исключения путей
exclude: []

# Принятые находки. Все поля обязательны; после даты expires исключение не действует.
exceptions: []
#  - check: sast
#    rule: B101
#    path: "tests/*"
#    reason: assert в тестах
#    approved_by: ИБ, Фамилия
#    expires: 2027-03-01
"""
