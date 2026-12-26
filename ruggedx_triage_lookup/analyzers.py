# SPDX-License-Identifier: Apache-2.0
"""Native analysers for programs that use Cisco's scanners as Python libraries.

Both scanners take custom analysers in Python, not from their command lines; there, use ruggedx-lookup.
Both can also pass analysers' findings to a language model service. ruggedx's verdict must not go to one, so
these analysers refuse to look anything up while such a step is switched on; use ruggedx-lookup afterwards.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable

from .core import Answer, Client, LookupProblem, load_key, parse_target

NAME = "ruggedx_triage_lookup"
WITH_MODEL = (
    "ruggedx Triage was not asked: this scan passes findings to a language model. "
    "Run ruggedx-lookup on the finished report instead."
)


def _skill_scan_uses_model(scanner) -> bool:
    names = {a.get_name() for a in scanner.analyzers}
    return bool(names & {"llm_analyzer", "meta_analyzer"}) or bool(scanner.policy.adjudicator.enabled)


def add_to_skill_scanner(scanner, target: str | Callable[[object], str | None], client: Client | None = None):
    """Adds the lookup to a skill_scanner SkillScanner and returns the analyser.

    target: what is scanned, such as "github:owner/repo/folder@commit"; or, for several skills, a function
    that gets each skill and returns its target, or None when it has no public name.
    """
    from skill_scanner.core.analyzers.base import BaseAnalyzer
    from skill_scanner.core.models import Finding, Severity, ThreatCategory

    if _skill_scan_uses_model(scanner):
        raise LookupProblem(WITH_MODEL)
    if isinstance(target, str):
        parse_target(target)  # a wrong target fails here, not in the middle of a scan
    client = client or Client(load_key())
    levels = {"malicious": Severity.CRITICAL, "suspicious": Severity.HIGH, "insecure": Severity.MEDIUM, "caution": Severity.LOW}

    class RuggedxTriageLookup(BaseAnalyzer):
        def analyze(self, skill):
            answer = None
            if _skill_scan_uses_model(scanner):  # added after this analyser
                word, message = "NOT CHECKED", WITH_MODEL
            else:
                try:
                    name = target if isinstance(target, str) else target(skill)
                    if name is None:
                        raise LookupProblem("The skill has no public name to look up. Not checked does not mean safe.")
                    answer = client.lookup(parse_target(name))
                    word, message = answer.word, f"{answer.item.label}. {answer.message}"
                except LookupProblem as e:
                    word, message = "NOT CHECKED", str(e)
            verdict = answer.verdict if answer else None
            bad = verdict in levels
            return [
                Finding(
                    id="RUGGEDX_TRIAGE_LOOKUP",
                    rule_id="RUGGEDX_TRIAGE_LOOKUP",
                    category=ThreatCategory.SUPPLY_CHAIN_ATTACK if bad else ThreatCategory.POLICY_VIOLATION,
                    severity=levels.get(verdict, Severity.INFO),
                    title=f"ruggedx Triage: {word}",
                    description=message,
                    remediation=f"See {answer.item.page}" if answer else None,
                    analyzer=NAME,
                    metadata={"verdict": verdict, "status": "answered" if verdict else "not-checked"},
                )
            ]

    analyzer = RuggedxTriageLookup(NAME, scanner.policy)
    scanner.add_analyzer(analyzer)
    return analyzer


def mcp_scanner_analyzer(target: str, config, client: Client | None = None):
    """An analyser for mcpscanner: Scanner(config, custom_analyzers=[mcp_scanner_analyzer("npm:name@1.2.3", config)]).

    It looks the package up once and adds a finding for every tool when the verdict is caution or worse. It adds
    nothing for clean or not checked, because this scanner counts any finding as unsafe: read analyser.answer.
    """
    from mcpscanner.core.analyzers.base import BaseAnalyzer

    if config.llm_provider_api_key or "bedrock/" in (config.llm_model or ""):
        raise LookupProblem(WITH_MODEL)
    item = parse_target(target)
    client = client or Client(load_key())
    levels = {"malicious": "HIGH", "suspicious": "MEDIUM", "insecure": "LOW", "caution": "INFO"}

    class RuggedxTriageLookup(BaseAnalyzer):
        answer: Answer | None = None
        _lock: asyncio.Lock | None = None

        async def analyze(self, content, context=None):
            self._lock = self._lock or asyncio.Lock()
            async with self._lock:
                if self.answer is None:
                    self.answer = await asyncio.to_thread(client.lookup, item)
            a = self.answer
            if a.verdict not in levels:
                return []
            return [
                self.create_security_finding(
                    severity=levels[a.verdict],
                    summary=f"ruggedx Triage: {a.word}. {a.item.label}. {a.message}",
                    threat_category="RUGGEDX TRIAGE LOOKUP",
                    details={"verdict": a.verdict, "page": a.item.page},
                )
            ]

    return RuggedxTriageLookup(NAME)
