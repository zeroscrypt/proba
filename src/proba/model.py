"""Общая модель результатов."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("low", "medium", "high", "critical")

# Статусы проверки. Только OK означает, что проверка действительно отработала.
OK = "ok"
MISSING = "missing"
ERROR = "error"
NOT_APPLICABLE = "not_applicable"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+")


def clean(value: object, limit: int = 300) -> str:
    """Текст из чужих файлов: без управляющих символов и ограниченной длины."""
    return _CONTROL.sub(" ", str(value or "")).strip()[:limit]


@dataclass
class Finding:
    check: str
    rule: str
    severity: str
    path: str
    line: int
    message: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            self.severity = "high"  # неизвестный уровень не занижаем
        self.rule = clean(self.rule, 120)
        self.path = clean(self.path, 400)
        self.message = clean(self.message)


@dataclass
class CheckResult:
    check: str
    tool: str
    status: str
    required: bool
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)
