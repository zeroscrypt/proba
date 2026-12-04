"""Отчёты: JSON (машинный), SARIF 2.1.0 (CI и IDE), Markdown (для людей)."""
from __future__ import annotations

import html
import json
from dataclasses import asdict
from pathlib import Path

from proba import __version__
from proba.gate import Decision
from proba.model import SEVERITIES, CheckResult


def _md(text: object) -> str:
    out = html.escape(str(text), quote=False)
    for char in "\\`*_[]|":
        out = out.replace(char, "\\" + char)
    return out


def markdown(meta: dict, results: list[CheckResult], d: Decision) -> str:
    lines = [f"# Отчёт proba: {_md(meta['project'])}", "",
             f"**Итог: {d.verdict}**", "",
             f"- Время: {meta['time']}", f"- Режим: {meta['mode']}",
             f"- Настройки: {meta.get('config', 'файл')}", f"- Коммит: {_md(meta['commit'])}",
             f"- Порог: {meta['fail_on']}", f"- Версия proba: {__version__}", "",
             "| Проверка | Инструмент | Статус | Обязательна | Находок | Пояснение |",
             "|---|---|---|---|---|---|"]
    lines += [f"| {r.check} | {_md(r.tool)} | {r.status} | {'да' if r.required else 'нет'} | "
              f"{len(r.findings)} | {_md(r.detail)} |" for r in results]
    for title, items in (("Блокирующие находки", d.blocking), ("Прочие находки", d.other)):
        if items:
            lines += ["", f"## {title}", "", "| Уровень | Проверка | Правило | Место | Описание |",
                      "|---|---|---|---|---|"]
            lines += [f"| {f.severity} | {f.check} | {_md(f.rule)} | {_md(f.path)}:{f.line} | {_md(f.message)} |"
                      for f in sorted(items, key=lambda f: -SEVERITIES.index(f.severity))]
    if d.problems:
        lines += ["", "## Что не проверено", ""] + [f"- {_md(p)}" for p in d.problems]
    if d.waived:
        lines += ["", "## Принятые исключения", ""]
        lines += [f"- {f.check} {_md(f.rule)} {_md(f.path)}: {_md(w.reason)} "
                  f"({_md(w.approved_by)}, до {w.expires})" for f, w in d.waived]
    if d.expired:
        lines += ["", "## Истёкшие исключения", ""]
        lines += [f"- {w.check} {_md(w.rule)} {_md(w.path)} (до {w.expires})" for w in d.expired]
    lines += ["", f"Скрыто по шаблонам exclude: {d.excluded}. Шаблоны: {_md(', '.join(meta['exclude']))}"]
    if meta["local_configs"]:
        lines += ["", "Внимание: в проекте есть настройки инструментов, которые могут ослаблять проверки: "
                  + _md(", ".join(meta["local_configs"]))]
    lines += ["", "PASS означает только, что включённые проверки не нашли блокирующих проблем."]
    return "\n".join(lines) + "\n"


def sarif(results: list[CheckResult], d: Decision) -> dict:
    level = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
    waived = {id(f) for f, _ in d.waived}
    visible = {id(f) for f in d.blocking + d.other} | waived
    runs = []
    for r in results:
        items = []
        for f in r.findings:
            if id(f) not in visible:
                continue
            location = {"artifactLocation": {"uri": f.path or "."}}
            if f.line > 0:
                location["region"] = {"startLine": f.line}
            entry = {"ruleId": f.rule, "level": level[f.severity], "message": {"text": f.message},
                     "locations": [{"physicalLocation": location}]}
            if id(f) in waived:
                entry["suppressions"] = [{"kind": "external"}]
            items.append(entry)
        runs.append({"tool": {"driver": {"name": f"proba/{r.check}"}}, "results": items,
                     "invocations": [{"executionSuccessful": r.status in ("ok", "not_applicable")}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}


def write(out: Path, meta: dict, results: list[CheckResult], d: Decision) -> None:
    out.mkdir(parents=True, exist_ok=True)
    data = {"meta": meta, "verdict": d.verdict, "problems": d.problems, "excluded": d.excluded,
            "checks": [asdict(r) for r in results],
            "blocking": [asdict(f) for f in d.blocking],
            "waived": [{"finding": asdict(f), "reason": w.reason, "approved_by": w.approved_by,
                        "expires": w.expires.isoformat()} for f, w in d.waived]}
    (out / "report.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "report.sarif").write_text(json.dumps(sarif(results, d), ensure_ascii=False, indent=2),
                                      encoding="utf-8")
    (out / "report.md").write_text(markdown(meta, results, d), encoding="utf-8")
