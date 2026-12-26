# SPDX-License-Identifier: Apache-2.0
"""Reads the scanners' JSON and SARIF reports, and adds the lookups. Nothing the scanner wrote is changed."""
from __future__ import annotations

from collections import Counter

from . import __version__
from .core import SITE, Answer, LookupProblem, clean_text

NOTE = (
    "A separate lookup of an earlier ruggedx Triage scan. It does not change the scanner's own result. "
    "Not checked does not mean safe."
)
_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN", "SAFE"]
_TOOLS = {"skillspector": "SkillSpector", "skill-scanner": "skill-scanner", "mcp-scanner": "mcp-scanner"}


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _worst(words) -> str:
    words = {str(w).upper() for w in words}
    return next((w for w in _ORDER if w in words), "none given")


def describe(report) -> tuple[str, str]:
    """(the scanner, its own result in one line)"""
    if isinstance(report, dict) and isinstance(report.get("runs"), list):
        runs = [_dict(r) for r in report["runs"] if _driver(r) != "ruggedx-triage-lookup"]
        levels = Counter(str(_dict(x).get("level", "warning")) for r in runs for x in _list(r.get("results")))
        names = ", ".join(dict.fromkeys(_TOOLS.get(_driver(r), clean_text(_driver(r), 60)) for r in runs)) or "SARIF"
        found = ", ".join(f"{n} {clean_text(k, 20)}" for k, n in sorted(levels.items())) or "no findings"
        return names, found
    if isinstance(report, dict) and isinstance(report.get("risk_assessment"), dict):
        r = report["risk_assessment"]
        return "SkillSpector", clean_text(
            f"risk {r.get('severity')} (score {r.get('score')}), recommendation {r.get('recommendation')}, "
            f"{len(_list(report.get('issues')))} finding(s), highest {r.get('max_issue_severity') or 'none'}"
        )
    if isinstance(report, dict) and "max_severity" in report and "findings" in report:
        return "skill-scanner", clean_text(
            f"highest severity {report['max_severity']}, {len(_list(report['findings']))} finding(s)"
        )
    if isinstance(report, dict) and isinstance(report.get("results"), list) and "summary" in report:
        rs = [_dict(r) for r in report["results"]]
        return "skill-scanner", clean_text(
            f"{len(rs)} skill(s), highest severity {_worst(r.get('max_severity') for r in rs)}, "
            f"{sum(len(_list(r.get('findings'))) for r in rs)} finding(s)"
        )
    if isinstance(report, dict) and isinstance(report.get("skills"), list):
        return "SkillSpector", clean_text(
            f"{len(report['skills'])} skill(s), highest risk {report.get('risk_severity')} "
            f"(score {report.get('max_risk_score')}), recommendation {report.get('risk_recommendation')}"
        )
    rows = report.get("scan_results") if isinstance(report, dict) else report
    if isinstance(rows, list) and all(isinstance(r, dict) and "is_safe" in r for r in rows):
        found = [f for r in rows for f in _dict(r.get("findings")).values() if isinstance(f, dict)]
        bad = sum(r["is_safe"] is False for r in rows)
        unknown = sum(r["is_safe"] is None for r in rows)
        return "mcp-scanner", clean_text(
            f"{len(rows)} item(s), {bad} with findings, {unknown} not fully scanned, "
            f"highest severity {_worst(f.get('severity') for f in found)}"
        )
    raise LookupProblem("This is not a JSON or SARIF report from SkillSpector, skill-scanner or mcp-scanner.")


def _driver(run) -> str:
    return str(_dict(_dict(_dict(run).get("tool")).get("driver")).get("name", "unnamed tool"))


def target_in(report) -> str | None:
    """The public name a report gives for what was scanned (used only with --from-report)."""
    if not isinstance(report, dict):
        return None
    places = [_dict(_dict(report.get("skill")).get("origin")).get("source"), report.get("server_url")]
    for run in _list(report.get("runs")):
        places.append(_dict(_dict(_dict(run).get("properties")).get("inputOrigin")).get("source"))
    for p in places:
        if isinstance(p, str) and p.startswith(("npm:", "pypi:", "https://github.com/")):
            return p
    return None


def record(a: Answer) -> dict:
    """What is written to a report: the verdict, never what was found or how."""
    return {
        "item": a.item.label,
        "sent": a.item.query(),
        "status": "answered" if a.verdict else "not-checked",
        "verdict": a.verdict,
        "exact": a.exact,
        "rated": a.rated,
        "scanned_on": a.scanned,
        "message": a.message,
        "page": a.item.page,
    }


def combine(report, answers: list[Answer]):
    """The same report with the lookups added: a second SARIF run, or one new key."""
    if isinstance(report, list):  # mcp-scanner --raw or -o: a bare list, which has no room for a key
        report = {"scan_results": report}
    if isinstance(report.get("runs"), list):
        kept = [r for r in report["runs"] if _driver(r) != "ruggedx-triage-lookup"]
        return {**report, "runs": [*kept, _sarif_run(answers)]}
    return {
        **report,
        "ruggedx_triage": {"tool": f"ruggedx-triage-lookup {__version__}", "note": NOTE, "lookups": [record(a) for a in answers]},
    }


def _sarif_run(answers: list[Answer]) -> dict:
    results = []
    for a in answers:
        r = {
            "ruleId": "ruggedx-triage-lookup",
            "message": {"text": f"ruggedx Triage: {a.word}. {a.item.label}. {a.message}"},
            "properties": record(a),
        }
        if a.verdict in (None, "clean"):
            r.update(kind="open" if a.verdict is None else "informational", level="none")
        else:
            r["level"] = {"malicious": "error", "suspicious": "warning"}.get(a.verdict, "note")
        if a.item.kind == "github":
            r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f"{a.item.path}/SKILL.md"}}}]
        results.append(r)
    rule = {
        "id": "ruggedx-triage-lookup",
        "shortDescription": {"text": "ruggedx Triage's existing verdict"},
        "fullDescription": {"text": NOTE},
        "helpUri": f"{SITE}/triage.html",
    }
    driver = {"name": "ruggedx-triage-lookup", "version": __version__, "informationUri": f"{SITE}/triage.html", "rules": [rule]}
    return {"tool": {"driver": driver}, "results": results}
