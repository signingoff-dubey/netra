"""Core data models shared by every NETRA agent.

Every model that can carry an identity carries a MAC address: MAC is the
primary identity key across the whole system (PRD FR17). A flow that cannot be
resolved to a MAC is explicitly marked unattributed with a reason -- it is
never silently dropped.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Optional

WIRE_CONTRACT_VERSION = "1.1.0"


def now() -> float:
    """Wall-clock seconds. Single source of time for every stage stamp."""
    return time.time()


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class IncidentState(str, Enum):
    """Incident lifecycle (PRD FR10)."""

    OBSERVED = "observed"
    CORRELATED = "correlated"
    SCORED = "scored"
    TRIAGED = "triaged"
    ADJUDICATED = "adjudicated"
    ACTIONED = "actioned"
    DISMISSED = "dismissed"
    AWAITING_APPROVAL = "awaiting_approval"


class ResponseAction(str, Enum):
    TCP_RST = "tcp_rst"
    FIREWALL_BLOCK = "firewall_block"
    SWITCH_QUARANTINE = "switch_quarantine"
    NONE = "none"


@dataclass
class FlowEvent:
    """Wire-truth flow metadata from the tap agent. Metadata only -- no payload."""

    flow_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_out: int
    bytes_in: int
    packets: int
    started_at: float
    observed_at: float
    # Post-NAT view: what a perimeter tool would see, i.e. the shared egress IP.
    public_ip: Optional[str] = None
    # Filled by the correlation agent. None means unattributed.
    mac: Optional[str] = None
    first_packet_at: Optional[float] = None
    label: Optional[str] = None  # ground truth from the simulator, for scoring only

    def key(self) -> tuple:
        return (self.src_ip, self.src_port, self.dst_ip, self.dst_port, self.protocol)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProcessBinding:
    pid: int
    process: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    protocol: str = "tcp"


@dataclass
class EndpointReport:
    """Host truth from an endpoint sensor.

    This is the wire contract shared by the Python, Go, and Rust sensor builds
    (PRD FR2). Any change here is a contract version bump.
    """

    contract_version: str
    agent_id: str
    implementation: str  # "python" | "go" | "rust"
    hostname: str
    mac: str
    ip: str
    reported_at: float
    bindings: list[ProcessBinding] = field(default_factory=list)
    # Sockets that closed in the last few seconds. A real sensor reports these
    # too, and without them a connection severed in milliseconds would be
    # indistinguishable from one the agent is hiding.
    recent_bindings: list[ProcessBinding] = field(default_factory=list)
    arp_table: dict[str, str] = field(default_factory=dict)  # ip -> mac
    dhcp_lease: Optional[dict[str, Any]] = None
    user: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnomalyScore:
    mac: Optional[str]
    flow_id: str
    score: float  # 0.0 .. 1.0
    severity: Severity
    features: dict[str, float]
    reasons: list[str]
    baseline_ready: bool
    scored_at: float = field(default_factory=now)


@dataclass
class TriageVerdict:
    """Strict verdict schema. Every tier must return exactly this shape."""

    verdict: Verdict
    severity: Severity
    confidence: float  # 0.0 .. 1.0
    reasoning: str
    evidence_ids: list[str]
    tier: str
    model: str
    latency_ms: float
    escalated_from: Optional[str] = None
    decided_at: float = field(default_factory=now)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        d["severity"] = self.severity.value
        return d


@dataclass
class StageStamp:
    stage: str
    at: float
    detail: str = ""


@dataclass
class Incident:
    """Per-incident state, owned by the orchestrator."""

    incident_id: str
    flow: FlowEvent
    state: IncidentState = IncidentState.OBSERVED
    mac: Optional[str] = None
    unattributed_reason: Optional[str] = None
    identity: dict[str, Any] = field(default_factory=dict)
    score: Optional[AnomalyScore] = None
    verdicts: list[TriageVerdict] = field(default_factory=list)
    final_verdict: Optional[TriageVerdict] = None
    actions: list[dict[str, Any]] = field(default_factory=list)
    stamps: list[StageStamp] = field(default_factory=list)
    fast_path: bool = False
    created_at: float = field(default_factory=now)

    def stamp(self, stage: str, detail: str = "") -> StageStamp:
        s = StageStamp(stage=stage, at=now(), detail=detail)
        self.stamps.append(s)
        return s

    @property
    def first_packet_at(self) -> float:
        return self.flow.first_packet_at or self.flow.started_at

    def latency_to(self, stage: str) -> Optional[float]:
        """Seconds from the flow's first packet to the named stage."""
        for s in self.stamps:
            if s.stage == stage:
                return s.at - self.first_packet_at
        return None

    @property
    def kill_latency(self) -> Optional[float]:
        """First packet -> connection severed. The headline number (PRD SC2a)."""
        return self.latency_to("severed")

    def latency_breakdown(self) -> list[dict[str, Any]]:
        out = []
        prev = self.first_packet_at
        for s in self.stamps:
            out.append(
                {
                    "stage": s.stage,
                    "detail": s.detail,
                    "delta_ms": round((s.at - prev) * 1000, 2),
                    "since_first_packet_ms": round((s.at - self.first_packet_at) * 1000, 2),
                }
            )
            prev = s.at
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "state": self.state.value,
            "mac": self.mac,
            "unattributed_reason": self.unattributed_reason,
            "identity": self.identity,
            "flow": self.flow.to_dict(),
            "score": (
                {
                    "score": round(self.score.score, 3),
                    "severity": self.score.severity.value,
                    "features": {k: round(v, 3) for k, v in self.score.features.items()},
                    "reasons": self.score.reasons,
                    "baseline_ready": self.score.baseline_ready,
                }
                if self.score
                else None
            ),
            "verdicts": [v.to_dict() for v in self.verdicts],
            "final_verdict": self.final_verdict.to_dict() if self.final_verdict else None,
            "actions": self.actions,
            "fast_path": self.fast_path,
            "kill_latency_ms": (
                round(self.kill_latency * 1000, 2) if self.kill_latency is not None else None
            ),
            "latency_breakdown": self.latency_breakdown(),
            "created_at": self.created_at,
        }


@dataclass
class TamperSignal:
    """Endpoint/wire divergence or agent silence (PRD FR6)."""

    mac: Optional[str]
    agent_id: Optional[str]
    kind: str  # "silence" | "divergence"
    detail: str
    severity: Severity = Severity.HIGH
    raised_at: float = field(default_factory=now)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d
