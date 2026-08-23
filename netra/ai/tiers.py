"""Triage tiers.

Tier 1  Ollama qwen2.5:7b, local  -- every flagged event, zero cost, zero egress
Tier 2  Groq, hosted             -- ambiguous or low-confidence cases
Tier 3  Gemini, hosted           -- high severity or still ambiguous

Tier 0 is a deterministic rule adjudicator. It is not a model: it is the fast
path's decision function and the offline fallback when no model is reachable, so
NETRA still produces an auditable verdict on a laptop with no API keys.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Optional

from ..config import AIConfig
from ..core.models import Severity, TriageVerdict, Verdict
from . import prompts
from .schema import SchemaError, extract_json, parse_verdict

log = logging.getLogger("netra.ai.tiers")


class TierError(RuntimeError):
    """The tier failed: unreachable, timed out, or broke the schema."""


class Tier:
    name = "tier"
    model = "none"

    async def available(self) -> bool:
        raise NotImplementedError

    async def adjudicate(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        raise NotImplementedError


class HeuristicTier(Tier):
    """Deterministic adjudicator -- the fast path's decision function."""

    name = "heuristic"
    model = "netra-rules-v1"

    async def available(self) -> bool:
        return True

    def decide(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        started = time.perf_counter()
        score_block = evidence.get("score") or {}
        score = float(score_block.get("score", 0.0))
        reasons = list(score_block.get("reasons") or [])
        tamper = evidence.get("tamper") or []
        baseline_ready = bool(score_block.get("baseline_ready"))

        confidence = min(0.99, 0.5 + score / 2)
        if tamper:
            score = min(1.0, score + 0.2)
            confidence = min(0.99, confidence + 0.1)
            reasons.append("endpoint agent tampering corroborates intent")
        if not baseline_ready:
            confidence = min(confidence, 0.6)

        if score >= 0.85:
            verdict, severity = Verdict.MALICIOUS, Severity.CRITICAL
        elif score >= 0.65:
            verdict, severity = Verdict.MALICIOUS, Severity.HIGH
        elif score >= 0.4:
            verdict, severity = Verdict.SUSPICIOUS, Severity.MEDIUM
        elif score >= 0.2:
            verdict, severity = Verdict.SUSPICIOUS, Severity.LOW
        else:
            verdict, severity = Verdict.BENIGN, Severity.INFO

        return TriageVerdict(
            verdict=verdict,
            severity=severity,
            confidence=round(confidence, 3),
            reasoning="; ".join(reasons[:4]) or "no deviation from baseline",
            evidence_ids=evidence.get("evidence_ids", []),
            tier=self.name,
            model=self.model,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            escalated_from=escalated_from,
        )

    async def adjudicate(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        return self.decide(evidence, escalated_from)


class _HTTPTier(Tier):
    """Shared plumbing for the model-backed tiers."""

    timeout_s = 10.0

    def __init__(self, cfg: AIConfig) -> None:
        self.cfg = cfg

    async def _post(self, url: str, payload: dict, headers: Optional[dict] = None) -> dict:
        import httpx

        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                resp = await client.post(url, json=payload, headers=headers or {})
                resp.raise_for_status()
                return resp.json()
        except Exception as exc:
            raise TierError(f"{self.name} call failed: {exc}") from exc

    def _finish(self, text: str, started: float, escalated_from: Optional[str]) -> TriageVerdict:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        try:
            payload = extract_json(text)
            return parse_verdict(payload, self.name, self.model, latency_ms, escalated_from)
        except SchemaError as exc:
            raise TierError(f"{self.name} returned an invalid verdict: {exc}") from exc


class OllamaTier(_HTTPTier):
    """Tier 1 -- local model, no egress, handles the bulk of events."""

    name = "local"

    def __init__(self, cfg: AIConfig) -> None:
        super().__init__(cfg)
        self.model = cfg.ollama_model
        self.timeout_s = cfg.local_timeout_s

    async def available(self) -> bool:
        import httpx

        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.get(f"{self.cfg.ollama_host}/api/tags")
                resp.raise_for_status()
                names = [m.get("name", "") for m in resp.json().get("models", [])]
                return any(n.split(":")[0] == self.model.split(":")[0] for n in names)
        except Exception:
            return False

    async def adjudicate(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        started = time.perf_counter()
        data = await self._post(
            f"{self.cfg.ollama_host}/api/chat",
            {
                "model": self.model,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1},
                "messages": [
                    {"role": "system", "content": prompts.system_prompt()},
                    {"role": "user", "content": prompts.user_prompt(evidence)},
                ],
            },
        )
        return self._finish(data.get("message", {}).get("content", ""), started, escalated_from)


class GroqTier(_HTTPTier):
    """Tier 2 -- fast hosted second opinion on ambiguous cases."""

    name = "fast_hosted"

    def __init__(self, cfg: AIConfig) -> None:
        super().__init__(cfg)
        self.model = cfg.groq_model
        self.timeout_s = cfg.hosted_timeout_s

    async def available(self) -> bool:
        return bool(self.cfg.groq_api_key)

    async def adjudicate(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        if not self.cfg.groq_api_key:
            raise TierError("GROQ_API_KEY not set")
        started = time.perf_counter()
        data = await self._post(
            "https://api.groq.com/openai/v1/chat/completions",
            {
                "model": self.model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": prompts.system_prompt()},
                    {"role": "user", "content": prompts.user_prompt(evidence)},
                ],
            },
            headers={"Authorization": f"Bearer {self.cfg.groq_api_key}"},
        )
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError) as exc:
            raise TierError(f"unexpected Groq response shape: {exc}") from exc
        return self._finish(text, started, escalated_from)


class GeminiTier(_HTTPTier):
    """Tier 3 -- final adjudication before any autonomous action."""

    name = "adjudication"

    def __init__(self, cfg: AIConfig) -> None:
        super().__init__(cfg)
        self.model = cfg.gemini_model
        self.timeout_s = cfg.hosted_timeout_s

    async def available(self) -> bool:
        return bool(self.cfg.gemini_api_key)

    async def adjudicate(self, evidence: dict[str, Any], escalated_from: Optional[str] = None) -> TriageVerdict:
        if not self.cfg.gemini_api_key:
            raise TierError("GEMINI_API_KEY not set")
        started = time.perf_counter()
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent?key={self.cfg.gemini_api_key}"
        )
        data = await self._post(
            url,
            {
                "systemInstruction": {"parts": [{"text": prompts.system_prompt()}]},
                "contents": [{"role": "user", "parts": [{"text": prompts.user_prompt(evidence)}]}],
                "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
            },
        )
        try:
            text = data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError) as exc:
            raise TierError(f"unexpected Gemini response shape: {exc}") from exc
        return self._finish(text, started, escalated_from)
