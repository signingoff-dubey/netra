"""Strict verdict schema shared by every triage tier.

A tier that cannot produce this shape has failed. It has not produced a verdict,
and the orchestrator treats the two differently: a failure escalates or falls
back, it never decides anything.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..core.models import Severity, TriageVerdict, Verdict

VERDICT_SCHEMA = {
    "verdict": "benign | suspicious | malicious | unknown",
    "severity": "info | low | medium | high | critical",
    "confidence": "float between 0 and 1",
    "reasoning": "one or two sentences citing the evidence",
    "evidence_ids": ["list of evidence ids you used"],
}


class SchemaError(ValueError):
    """The tier returned something that is not a valid verdict."""


def extract_json(text: str) -> dict[str, Any]:
    """Pull the first JSON object out of a model response."""
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.MULTILINE).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if not match:
        raise SchemaError(f"no JSON object in response: {text[:200]!r}")
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        raise SchemaError(f"malformed JSON in response: {exc}") from exc


def parse_verdict(
    payload: dict[str, Any],
    tier: str,
    model: str,
    latency_ms: float,
    escalated_from: str | None = None,
) -> TriageVerdict:
    """Validate and coerce a raw model payload into a TriageVerdict."""
    try:
        verdict = Verdict(str(payload["verdict"]).strip().lower())
    except (KeyError, ValueError) as exc:
        raise SchemaError(f"invalid or missing 'verdict': {payload.get('verdict')!r}") from exc

    try:
        severity = Severity(str(payload["severity"]).strip().lower())
    except (KeyError, ValueError) as exc:
        raise SchemaError(f"invalid or missing 'severity': {payload.get('severity')!r}") from exc

    try:
        confidence = float(payload["confidence"])
    except (KeyError, TypeError, ValueError) as exc:
        raise SchemaError(f"invalid or missing 'confidence': {payload.get('confidence')!r}") from exc
    if not 0.0 <= confidence <= 1.0:
        raise SchemaError(f"confidence out of range: {confidence}")

    reasoning = str(payload.get("reasoning", "")).strip()
    if not reasoning:
        raise SchemaError("empty 'reasoning'")

    evidence = payload.get("evidence_ids") or []
    if isinstance(evidence, str):
        evidence = [evidence]

    return TriageVerdict(
        verdict=verdict,
        severity=severity,
        confidence=confidence,
        reasoning=reasoning[:600],
        evidence_ids=[str(e) for e in evidence][:20],
        tier=tier,
        model=model,
        latency_ms=latency_ms,
        escalated_from=escalated_from,
    )
