"""Исключения и итоговое решение."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from proba.config import Config, Waiver
from proba.model import ERROR, MISSING, OK, SEVERITIES, CheckResult, Finding

PASS, FAIL, INCOMPLETE = "PASS", "FAIL", "INCOMPLETE"
EXIT_CODES = {PASS: 0, FAIL: 1, INCOMPLETE: 2}


@dataclass
class Decision:
    verdict: str
    blocking: list[Finding] = field(default_factory=list)
    other: list[Finding] = field(default_factory=list)
    waived: list[tuple[Finding, Waiver]] = field(default_factory=list)
    excluded: int = 0
    expired: list[Waiver] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def decide(results: list[CheckResult], config: Config, today: dt.date | None = None) -> Decision:
    today = today or dt.datetime.now().astimezone().date()
    decision = Decision(PASS)
    active = [w for w in config.waivers if w.expires >= today]
    decision.expired = [w for w in config.waivers if w.expires < today]
    threshold = SEVERITIES.index(config.fail_on)

    for result in results:
        if result.required and result.status in (MISSING, ERROR):
            decision.problems.append(f"{result.check}: {result.detail}")
        for finding in result.findings:
            # непройденный тест нельзя спрятать шаблоном exclude
            if finding.check != "tests" and any(fnmatchcase(finding.path, p) for p in config.exclude):
                decision.excluded += 1
                continue
            waiver = next((w for w in active if w.check == finding.check and w.rule == finding.rule
                           and fnmatchcase(finding.path, w.path)), None)
            if waiver:
                decision.waived.append((finding, waiver))
            elif result.required and SEVERITIES.index(finding.severity) >= threshold:
                decision.blocking.append(finding)
            else:
                decision.other.append(finding)

    if not any(r.required and r.status == OK for r in results):
        decision.problems.append("ни одна обязательная проверка не выполнена")
    if decision.blocking:
        decision.verdict = FAIL
    elif decision.problems:
        decision.verdict = INCOMPLETE
    return decision
