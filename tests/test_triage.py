"""Triage: the deterministic tier, and the routing rules above it.

A tier failure is not a verdict. These tests hold that line: an unreachable,
slow, or schema-breaking tier must never decide anything.
"""

from __future__ import annotations

import asyncio

import pytest

from netra.ai.orchestrator import AIOrchestrator
from netra.ai.tiers import HeuristicTier, Tier, TierError
from netra.config import AIConfig
from netra.core.models import Severity, TriageVerdict, Verdict
from netra.storage.graph import IdentityGraph

from .conftest import evidence_for, run


# --------------------------------------------------------------- stub tiers

class StubTier(Tier):
    """A model tier that answers instantly with whatever the test dictates."""

    timeout_s = 1.0

    def __init__(self, name: str, verdict: Verdict, severity: Severity, confidence: float) -> None:
        self.name = name
        self.model = f"stub-{name}"
        self._verdict, self._severity, self._confidence = verdict, severity, confidence
        self.calls = 0

    async def available(self) -> bool:
        return True

    async def adjudicate(self, evidence, escalated_from=None) -> TriageVerdict:
        self.calls += 1
        return TriageVerdict(
            verdict=self._verdict, severity=self._severity, confidence=self._confidence,
            reasoning="stub verdict", evidence_ids=["ev-1"], tier=self.name,
            model=self.model, latency_ms=1.0, escalated_from=escalated_from,
        )


class FailingTier(StubTier):
    async def adjudicate(self, evidence, escalated_from=None) -> TriageVerdict:
        self.calls += 1
        raise TierError(f"{self.name} unreachable")


class HangingTier(StubTier):
    timeout_s = 0.05

    async def adjudicate(self, evidence, escalated_from=None) -> TriageVerdict:
        self.calls += 1
        await asyncio.sleep(30)
        raise AssertionError("should have timed out")


def orchestrator_with(*tiers: StubTier, graph=None, cfg: AIConfig | None = None) -> AIOrchestrator:
    ai = AIOrchestrator(cfg or AIConfig(), graph=graph)
    ai.chain = list(tiers)
    ai.availability = {t.name: True for t in tiers}
    ai.availability["heuristic"] = True
    return ai


# ---------------------------------------------------------- heuristic tier

@pytest.mark.parametrize("score, verdict, severity", [
    (0.05, Verdict.BENIGN, Severity.INFO),
    (0.30, Verdict.SUSPICIOUS, Severity.LOW),
    (0.50, Verdict.SUSPICIOUS, Severity.MEDIUM),
    (0.70, Verdict.MALICIOUS, Severity.HIGH),
    (0.95, Verdict.MALICIOUS, Severity.CRITICAL),
])
def test_heuristic_bands(score, verdict, severity):
    decision = HeuristicTier().decide(evidence_for(score))
    assert decision.verdict is verdict
    assert decision.severity is severity


def test_heuristic_is_always_available():
    assert run(HeuristicTier().available()) is True


def test_tamper_corroboration_raises_the_call():
    tier = HeuristicTier()
    plain = tier.decide(evidence_for(0.6))
    corroborated = tier.decide(evidence_for(0.6, tamper=[{"kind": "divergence"}]))
    assert corroborated.confidence > plain.confidence
    assert corroborated.severity.rank >= plain.severity.rank
    assert "tampering corroborates intent" in corroborated.reasoning


def test_incomplete_baseline_caps_confidence():
    decision = HeuristicTier().decide(evidence_for(0.9, baseline_ready=False))
    assert decision.confidence <= 0.6


def test_heuristic_reasoning_cites_the_score_reasons():
    decision = HeuristicTier().decide(evidence_for(0.8, reasons=["40MB burst", "first contact"]))
    assert "40MB burst" in decision.reasoning


def test_heuristic_explains_itself_even_with_no_reasons():
    decision = HeuristicTier().decide(evidence_for(0.0, reasons=[]))
    assert decision.reasoning == "no deviation from baseline"


def test_heuristic_verdict_is_schema_valid_and_attributed():
    decision = HeuristicTier().decide(evidence_for(0.7))
    assert decision.tier == "heuristic"
    assert decision.model == "netra-rules-v1"
    assert 0.0 <= decision.confidence <= 1.0


# ------------------------------------------------------------- orchestration

def test_offline_mesh_still_produces_an_auditable_verdict():
    ai = AIOrchestrator(AIConfig(groq_api_key="", gemini_api_key=""))
    ai.availability = {"local": False, "fast_hosted": False, "adjudication": False, "heuristic": True}
    final, verdicts = run(ai.adjudicate(evidence_for(0.9)))
    assert final.tier == "heuristic"
    assert len(verdicts) == 1
    assert ai.counters["heuristic"] == 1
    assert ai.stats()["model_calls"] == 0


def test_a_confident_low_severity_model_verdict_stops_the_chain():
    local = StubTier("local", Verdict.BENIGN, Severity.LOW, 0.95)
    hosted = StubTier("fast_hosted", Verdict.MALICIOUS, Severity.CRITICAL, 0.99)
    ai = orchestrator_with(local, hosted)
    final, verdicts = run(ai.adjudicate(evidence_for(0.2)))
    assert final.tier == "local"
    assert hosted.calls == 0
    assert [v.tier for v in verdicts] == ["heuristic", "local"]


def test_low_confidence_escalates_to_the_next_tier():
    local = StubTier("local", Verdict.SUSPICIOUS, Severity.LOW, 0.40)
    hosted = StubTier("fast_hosted", Verdict.BENIGN, Severity.INFO, 0.98)
    ai = orchestrator_with(local, hosted)
    final, _ = run(ai.adjudicate(evidence_for(0.4)))
    assert local.calls == 1 and hosted.calls == 1
    assert final.tier == "fast_hosted"


def test_high_severity_always_reaches_adjudication():
    local = StubTier("local", Verdict.MALICIOUS, Severity.CRITICAL, 0.99)
    hosted = StubTier("fast_hosted", Verdict.MALICIOUS, Severity.HIGH, 0.99)
    adjudicator = StubTier("adjudication", Verdict.MALICIOUS, Severity.CRITICAL, 0.99)
    ai = orchestrator_with(local, hosted, adjudicator)
    final, _ = run(ai.adjudicate(evidence_for(0.95)))
    assert adjudicator.calls == 1
    assert final.tier == "adjudication"


def test_escalation_provenance_is_carried_down_the_chain():
    local = StubTier("local", Verdict.SUSPICIOUS, Severity.LOW, 0.3)
    hosted = StubTier("fast_hosted", Verdict.BENIGN, Severity.INFO, 0.99)
    ai = orchestrator_with(local, hosted)
    _, verdicts = run(ai.adjudicate(evidence_for(0.4)))
    by_tier = {v.tier: v for v in verdicts}
    assert by_tier["local"].escalated_from == "heuristic"
    assert by_tier["fast_hosted"].escalated_from == "local"


def test_a_failing_tier_is_skipped_not_trusted():
    broken = FailingTier("local", Verdict.BENIGN, Severity.INFO, 0.9)
    hosted = StubTier("fast_hosted", Verdict.MALICIOUS, Severity.MEDIUM, 0.9)
    ai = orchestrator_with(broken, hosted)
    final, verdicts = run(ai.adjudicate(evidence_for(0.5)))
    assert final.tier == "fast_hosted"
    assert all(v.tier != "local" for v in verdicts)
    assert ai.counters["failures"] == 1


def test_every_tier_failing_falls_back_to_the_last_valid_verdict():
    ai = orchestrator_with(
        FailingTier("local", Verdict.BENIGN, Severity.INFO, 0.9),
        FailingTier("fast_hosted", Verdict.BENIGN, Severity.INFO, 0.9),
    )
    final, verdicts = run(ai.adjudicate(evidence_for(0.88)))
    assert final.tier == "heuristic"
    assert final.verdict is Verdict.MALICIOUS
    assert len(verdicts) == 1


def test_a_hanging_tier_times_out_instead_of_stalling_the_incident():
    hanging = HangingTier("local", Verdict.BENIGN, Severity.INFO, 0.9)
    hosted = StubTier("fast_hosted", Verdict.MALICIOUS, Severity.MEDIUM, 0.9)
    ai = orchestrator_with(hanging, hosted)
    final, _ = run(ai.adjudicate(evidence_for(0.5)))
    assert final.tier == "fast_hosted"
    assert ai.counters["failures"] == 1


def test_unavailable_tiers_are_never_called():
    local = StubTier("local", Verdict.BENIGN, Severity.INFO, 0.9)
    ai = orchestrator_with(local)
    ai.availability["local"] = False
    final, _ = run(ai.adjudicate(evidence_for(0.3)))
    assert local.calls == 0
    assert final.tier == "heuristic"


def test_every_call_is_written_to_the_audit_trail():
    graph = IdentityGraph(":memory:")
    try:
        evidence = evidence_for(0.9)
        ai = orchestrator_with(
            StubTier("local", Verdict.MALICIOUS, Severity.CRITICAL, 0.99),
            FailingTier("fast_hosted", Verdict.BENIGN, Severity.INFO, 0.9),
            graph=graph,
        )
        run(ai.adjudicate(evidence))
        trail = graph.audit_trail(evidence["incident_id"])
        tiers = [row["tier"] for row in trail]
        assert "heuristic" in tiers and "local" in tiers
        assert any("FAILED" in row["detail"] for row in trail)
    finally:
        graph.close()


def test_probe_marks_the_heuristic_tier_reachable_regardless():
    ai = AIOrchestrator(AIConfig(ollama_host="http://127.0.0.1:1", groq_api_key="", gemini_api_key=""))
    availability = run(ai.probe())
    assert availability["heuristic"] is True
    assert availability["local"] is False


def test_offline_config_flag_tracks_missing_keys():
    from netra.config import Config

    assert Config().offline == (not (AIConfig().groq_api_key or AIConfig().gemini_api_key))
