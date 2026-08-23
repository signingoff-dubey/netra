"""Versioned triage prompts.

Prompts are part of the audit record: every verdict stores the prompt version
that produced it, so a decision can be re-read months later against the exact
instructions the model was given.
"""

from __future__ import annotations

import json
from typing import Any

PROMPT_VERSION = "triage-v1.0.0"

SYSTEM = """You are NETRA's insider-threat triage analyst.

You receive network flow metadata that has already been attributed to a specific
device by MAC address, plus that device's behavioural baseline deviation. You
never see packet payloads -- reason only from metadata: volume, destination,
timing, ports, process ownership, and baseline deviation.

Judge whether this flow represents insider misuse: data exfiltration, command
and control beaconing, lateral movement, or unauthorised access.

Weigh the evidence honestly:
- Large transfers to a destination the host has never contacted are suspicious.
- Highly regular intervals suggest automation, not a human.
- An endpoint agent hiding a flow the wire observed is strong evidence of intent.
- Ordinary volume to a known business destination is benign, even off-hours.
- An incomplete baseline lowers confidence; say so rather than guessing.

Reply with ONLY a JSON object, no prose, no code fences:
{schema}"""

USER = """Incident {incident_id}

Attribution
  MAC:            {mac}
  Host:           {hostname}
  User:           {user}
  Switch port:    {switch_port}
  Resolution:     {method}
  Public egress:  {public_ip} (shared by {shared_hosts} hosts)

Flow
  {src_ip}:{src_port} -> {dst_ip}:{dst_port}/{protocol}
  Bytes out:      {bytes_out}
  Bytes in:       {bytes_in}
  Packets:        {packets}
  Duration:       {duration_s}s

Anomaly score: {score} ({severity}), baseline {baseline_state}
Signals:
{reasons}

Tamper signals for this identity:
{tamper}

Evidence ids: {evidence_ids}

Return the JSON verdict."""


def system_prompt() -> str:
    return SYSTEM.format(schema=json.dumps(
        {
            "verdict": "benign|suspicious|malicious|unknown",
            "severity": "info|low|medium|high|critical",
            "confidence": 0.0,
            "reasoning": "one or two sentences citing the evidence",
            "evidence_ids": ["evidence-id"],
        },
        indent=2,
    ))


def user_prompt(evidence: dict[str, Any]) -> str:
    flow = evidence["flow"]
    identity = evidence.get("identity") or {}
    score = evidence.get("score") or {}
    reasons = score.get("reasons") or ["none"]
    tamper = evidence.get("tamper") or []

    return USER.format(
        incident_id=evidence.get("incident_id", "?"),
        mac=evidence.get("mac") or f"UNATTRIBUTED ({evidence.get('unattributed_reason')})",
        hostname=identity.get("hostname", "unknown"),
        user=identity.get("user", "unknown"),
        switch_port=identity.get("switch_port", "unknown"),
        method=evidence.get("method", "unknown"),
        public_ip=flow.get("public_ip", "n/a"),
        shared_hosts=evidence.get("shared_hosts", "?"),
        src_ip=flow["src_ip"],
        src_port=flow["src_port"],
        dst_ip=flow["dst_ip"],
        dst_port=flow["dst_port"],
        protocol=flow["protocol"],
        bytes_out=f"{flow['bytes_out']:,}",
        bytes_in=f"{flow['bytes_in']:,}",
        packets=flow["packets"],
        duration_s=round(max(0.0, flow["observed_at"] - flow["started_at"]), 2),
        score=round(score.get("score", 0.0), 3),
        severity=score.get("severity", "unknown"),
        baseline_state="complete" if score.get("baseline_ready") else "INCOMPLETE",
        reasons="\n".join(f"  - {r}" for r in reasons),
        tamper="\n".join(f"  - {t}" for t in tamper) if tamper else "  - none",
        evidence_ids=", ".join(evidence.get("evidence_ids", [])),
    )
