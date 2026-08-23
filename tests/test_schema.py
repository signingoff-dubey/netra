"""Verdict schema: a tier either produces exactly this shape or it has failed."""

from __future__ import annotations

import pytest

from netra.ai.schema import SchemaError, extract_json, parse_verdict
from netra.core.models import Severity, Verdict

VALID = {
    "verdict": "malicious",
    "severity": "critical",
    "confidence": 0.93,
    "reasoning": "40MB to a first-contact destination on a non-standard port.",
    "evidence_ids": ["flow-1", "score-1"],
}


def test_parses_a_well_formed_verdict():
    v = parse_verdict(VALID, tier="local", model="qwen2.5:7b", latency_ms=812.0)
    assert v.verdict is Verdict.MALICIOUS
    assert v.severity is Severity.CRITICAL
    assert v.confidence == pytest.approx(0.93)
    assert v.tier == "local" and v.model == "qwen2.5:7b"
    assert v.evidence_ids == ["flow-1", "score-1"]


def test_verdict_and_severity_are_case_and_space_insensitive():
    v = parse_verdict({**VALID, "verdict": " Suspicious ", "severity": "HIGH"},
                      tier="fast_hosted", model="m", latency_ms=1.0)
    assert v.verdict is Verdict.SUSPICIOUS
    assert v.severity is Severity.HIGH


def test_escalation_provenance_is_recorded():
    v = parse_verdict(VALID, tier="adjudication", model="gemini", latency_ms=1.0,
                      escalated_from="local")
    assert v.escalated_from == "local"


@pytest.mark.parametrize("payload, reason", [
    ({**VALID, "verdict": "probably-bad"}, "unknown verdict label"),
    ({**VALID, "severity": "catastrophic"}, "unknown severity label"),
    ({**VALID, "confidence": 1.4}, "confidence out of range"),
    ({**VALID, "confidence": -0.1}, "confidence out of range"),
    ({**VALID, "confidence": "very sure"}, "confidence not numeric"),
    ({**VALID, "reasoning": "   "}, "empty reasoning"),
    ({k: v for k, v in VALID.items() if k != "verdict"}, "missing verdict"),
    ({k: v for k, v in VALID.items() if k != "severity"}, "missing severity"),
    ({k: v for k, v in VALID.items() if k != "confidence"}, "missing confidence"),
])
def test_malformed_payloads_are_rejected(payload, reason):
    with pytest.raises(SchemaError):
        parse_verdict(payload, tier="local", model="m", latency_ms=1.0)


def test_reasoning_is_truncated_not_rejected():
    v = parse_verdict({**VALID, "reasoning": "x" * 5000}, tier="local", model="m", latency_ms=1.0)
    assert len(v.reasoning) == 600


def test_evidence_ids_accepts_a_bare_string():
    v = parse_verdict({**VALID, "evidence_ids": "flow-9"}, tier="local", model="m", latency_ms=1.0)
    assert v.evidence_ids == ["flow-9"]


def test_evidence_ids_is_capped():
    v = parse_verdict({**VALID, "evidence_ids": [f"e{i}" for i in range(50)]},
                      tier="local", model="m", latency_ms=1.0)
    assert len(v.evidence_ids) == 20


def test_extract_json_handles_bare_object():
    assert extract_json('{"verdict": "benign"}') == {"verdict": "benign"}


def test_extract_json_handles_fenced_block():
    text = '```json\n{"verdict": "benign", "confidence": 0.2}\n```'
    assert extract_json(text)["verdict"] == "benign"


def test_extract_json_handles_prose_wrapped_object():
    text = 'Here is my assessment:\n{"verdict": "malicious"}\nHope that helps.'
    assert extract_json(text)["verdict"] == "malicious"


def test_extract_json_rejects_response_with_no_object():
    with pytest.raises(SchemaError):
        extract_json("I am unable to assess this flow.")


def test_extract_json_rejects_malformed_object():
    with pytest.raises(SchemaError):
        extract_json('{"verdict": "malicious", }{')


def test_verdict_to_dict_is_json_safe():
    d = parse_verdict(VALID, tier="local", model="m", latency_ms=1.0).to_dict()
    assert d["verdict"] == "malicious"
    assert d["severity"] == "critical"


def test_severity_rank_is_ordered():
    ranks = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [s.rank for s in ranks] == sorted(s.rank for s in ranks)
