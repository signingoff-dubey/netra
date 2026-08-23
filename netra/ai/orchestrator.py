"""AI orchestration layer (PRD FR20).

Every model call in NETRA goes through here. No agent talks to a model directly.
This layer owns:

* tier routing and escalation policy
* prompt and evidence assembly (via :mod:`netra.ai.prompts`)
* per-tier hard timeouts and fallback between tiers
* strict verdict-schema validation
* the per-incident audit record: which tier decided, on what evidence, how long
  it took, and which tiers failed on the way there
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Optional

from ..config import AIConfig
from ..core.models import Severity, TriageVerdict
from .prompts import PROMPT_VERSION
from .tiers import GeminiTier, GroqTier, HeuristicTier, OllamaTier, Tier, TierError

log = logging.getLogger("netra.ai")


class AIOrchestrator:
    def __init__(self, cfg: Optional[AIConfig] = None, graph=None) -> None:
        self.cfg = cfg or AIConfig()
        self.graph = graph
        self.heuristic = HeuristicTier()
        self.local = OllamaTier(self.cfg)
        self.fast = GroqTier(self.cfg)
        self.adjudicator = GeminiTier(self.cfg)
        self.chain: list[Tier] = [self.local, self.fast, self.adjudicator]

        self.availability: dict[str, bool] = {}
        self.calls: list[dict[str, Any]] = []
        self.counters: dict[str, int] = {
            "local": 0,
            "fast_hosted": 0,
            "adjudication": 0,
            "heuristic": 0,
            "failures": 0,
        }

    async def probe(self) -> dict[str, bool]:
        """Check which tiers are reachable. Called once at startup."""
        results = await asyncio.gather(*(t.available() for t in self.chain), return_exceptions=True)
        self.availability = {
            tier.name: (result is True) for tier, result in zip(self.chain, results)
        }
        self.availability["heuristic"] = True
        log.info("tier availability: %s", self.availability)
        return self.availability

    # ---------------------------------------------------------------- routing

    def _should_escalate(self, verdict: TriageVerdict) -> bool:
        """Escalate on low confidence or high severity -- never round-robin."""
        if verdict.confidence < self.cfg.escalate_below_confidence:
            return True
        threshold = Severity(self.cfg.adjudicate_at_severity).rank
        return verdict.severity.rank >= threshold

    async def adjudicate(self, evidence: dict[str, Any]) -> tuple[TriageVerdict, list[TriageVerdict]]:
        """Run the tiered chain. Returns (final verdict, every verdict produced).

        The heuristic tier always runs first and for free: it guarantees an
        auditable verdict even when every model is unreachable.
        """
        incident_id = evidence.get("incident_id")
        evidence = dict(evidence)
        evidence["prompt_version"] = PROMPT_VERSION

        verdicts: list[TriageVerdict] = []
        baseline = self.heuristic.decide(evidence)
        verdicts.append(baseline)
        self.counters["heuristic"] += 1
        self._audit(incident_id, baseline, "rule adjudication (fast path)")

        final = baseline
        escalated_from = baseline.tier

        for tier in self.chain:
            if not self.availability.get(tier.name, False):
                self._audit_failure(incident_id, tier.name, "tier unavailable")
                continue
            try:
                verdict = await asyncio.wait_for(
                    tier.adjudicate(evidence, escalated_from=escalated_from),
                    timeout=tier.timeout_s + 1.0,
                )
            except (TierError, asyncio.TimeoutError) as exc:
                # A tier failure is not a verdict. Fall back to the last valid
                # one and mark the incident for analyst review.
                self.counters["failures"] += 1
                self._audit_failure(incident_id, tier.name, str(exc))
                log.warning("tier %s failed: %s", tier.name, exc)
                continue

            self.counters[tier.name] = self.counters.get(tier.name, 0) + 1
            verdicts.append(verdict)
            self._audit(incident_id, verdict, "model adjudication")
            final = verdict
            escalated_from = verdict.tier

            if not self._should_escalate(verdict):
                break

        return final, verdicts

    # ------------------------------------------------------------------ audit

    def _audit(self, incident_id: Optional[str], verdict: TriageVerdict, note: str) -> None:
        record = {
            "incident_id": incident_id,
            "tier": verdict.tier,
            "model": verdict.model,
            "verdict": verdict.verdict.value,
            "severity": verdict.severity.value,
            "confidence": verdict.confidence,
            "latency_ms": verdict.latency_ms,
            "prompt_version": PROMPT_VERSION,
            "note": note,
            "at": time.time(),
        }
        self.calls.append(record)
        if self.graph is not None:
            self.graph.audit(
                incident_id,
                "model_call",
                f"{verdict.verdict.value}/{verdict.severity.value} "
                f"conf={verdict.confidence} in {verdict.latency_ms}ms ({note}) "
                f"prompt={PROMPT_VERSION} :: {verdict.reasoning}",
                tier=verdict.tier,
                model=verdict.model,
            )

    def _audit_failure(self, incident_id: Optional[str], tier: str, detail: str) -> None:
        self.calls.append(
            {"incident_id": incident_id, "tier": tier, "failure": detail, "at": time.time()}
        )
        if self.graph is not None:
            self.graph.audit(incident_id, "model_call", f"FAILED: {detail}", tier=tier)

    def stats(self) -> dict[str, Any]:
        model_calls = sum(
            self.counters.get(name, 0) for name in ("local", "fast_hosted", "adjudication")
        )
        return {
            "availability": self.availability,
            "counters": dict(self.counters),
            "model_calls": model_calls,
            "prompt_version": PROMPT_VERSION,
            "models": {
                "local": self.cfg.ollama_model,
                "fast_hosted": self.cfg.groq_model,
                "adjudication": self.cfg.gemini_model,
            },
        }
