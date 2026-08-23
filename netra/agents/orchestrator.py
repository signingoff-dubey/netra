"""Orchestrator agent -- incident state machine and the two-path design.

The 1s floor (first packet -> severed) does not survive a serial
capture -> correlate -> score -> three-tier-LLM -> act pipeline. So the pipeline
splits:

**Fast path** (owns the budget)
    scored event -> in-memory MAC -> deterministic rule decision -> RST + firewall

**Deliberation path** (runs alongside, never in the way)
    the tiered LLM chain adjudicates the same incident concurrently and then
    confirms the action, escalates severity, or rolls it back as a false positive

Below-threshold events never take the fast path at all: they wait for
adjudication and queue for analyst approval (PRD FR13).
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict, deque
from typing import Any, Optional

from ..ai.orchestrator import AIOrchestrator
from ..config import ResponseConfig
from ..core.bus import MessageBus, Topics
from ..core.models import (
    FlowEvent,
    Incident,
    IncidentState,
    Severity,
    Verdict,
    new_id,
    now,
)
from ..storage.graph import IdentityGraph
from .response import ResponseAgent

log = logging.getLogger("netra.orchestrator")

# Flows below this score are not incidents at all -- they are normal traffic.
INCIDENT_FLOOR = 0.4


class OrchestratorAgent:
    def __init__(
        self,
        bus: MessageBus,
        graph: IdentityGraph,
        ai: AIOrchestrator,
        response: ResponseAgent,
        cfg: Optional[ResponseConfig] = None,
        shared_hosts: int = 0,
    ) -> None:
        self.bus = bus
        self.graph = graph
        self.ai = ai
        self.response = response
        self.cfg = cfg or ResponseConfig()
        self.shared_hosts = shared_hosts
        self.running = False

        self.incidents: dict[str, Incident] = {}
        self.by_flow: dict[str, str] = {}  # flow_id -> incident_id
        self.approval_queue: deque = deque(maxlen=200)
        self.tamper_by_mac: dict[str, list[str]] = defaultdict(list)
        self._deliberations: set[asyncio.Task] = set()

        self.stats_counters = {
            "incidents": 0,
            "fast_path_kills": 0,
            "queued_for_approval": 0,
            "rollbacks": 0,
            "confirmed": 0,
            "dismissed": 0,
            "budget_misses": 0,
        }

    # -------------------------------------------------------------------- run

    async def run(self) -> None:
        self.running = True
        await asyncio.gather(self._consume_scored(), self._consume_tamper())

    async def _consume_tamper(self) -> None:
        q = self.bus.subscribe(Topics.TAMPER)
        while self.running:
            try:
                signal = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            mac = signal.get("mac")
            if mac:
                self.tamper_by_mac[mac].append(f"{signal['kind']}: {signal['detail']}")
            self.graph.audit(None, "tamper", signal.get("detail", ""), tier="correlation")
            await self.bus.publish(Topics.INCIDENT_UPDATE, {"type": "tamper", "signal": signal})

    async def _consume_scored(self) -> None:
        q = self.bus.subscribe(Topics.SCORED)
        while self.running:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            await self._handle_scored(msg)

    # ------------------------------------------------------------- fast path

    async def _handle_scored(self, msg: dict[str, Any]) -> None:
        flow = FlowEvent(**msg["flow"])
        score_block = msg.get("score") or {}
        score = float(score_block.get("score", 0.0))
        mac = msg.get("mac")

        if score < INCIDENT_FLOOR:
            return  # ordinary traffic, no incident

        incident = self._incident_for(flow, msg)
        if incident.state in (IncidentState.ACTIONED, IncidentState.DISMISSED):
            return
        # Refresh the evolving flow view (bytes keep climbing while it runs).
        incident.flow = flow
        incident.flow.first_packet_at = incident.first_packet_at
        incident.mac = mac
        incident.unattributed_reason = msg.get("unattributed_reason")
        incident.identity = msg.get("identity") or {}
        incident.score = _score_from(score_block, flow, mac)

        if incident.state == IncidentState.OBSERVED:
            incident.stamp("correlated", f"{mac or 'unattributed'} via {msg.get('method')}")
            incident.state = IncidentState.CORRELATED
        incident.stamp("scored", f"score={score:.2f} severity={score_block.get('severity')}")
        incident.state = IncidentState.SCORED

        evidence = self._evidence(incident, msg)
        decision = self.ai.heuristic.decide(evidence)
        incident.verdicts.append(decision)
        incident.stamp("triaged_fast", f"{decision.verdict.value} conf={decision.confidence}")
        incident.state = IncidentState.TRIAGED

        if self._auto_action(decision):
            incident.fast_path = True
            action = self.response.sever(incident, reason=decision.reasoning[:120])
            incident.stamp("severed", f"tcp_rst={action['tcp_rst']} firewall={action['firewall']}")
            incident.state = IncidentState.ACTIONED
            self.stats_counters["fast_path_kills"] += 1
            latency = incident.kill_latency or 0.0
            if latency > self.cfg.kill_latency_budget_s:
                self.stats_counters["budget_misses"] += 1
                log.warning(
                    "kill latency %.3fs exceeded the %.1fs budget for %s",
                    latency,
                    self.cfg.kill_latency_budget_s,
                    incident.incident_id,
                )
            log.info(
                "SEVERED %s mac=%s dst=%s:%s in %.0fms",
                incident.incident_id,
                incident.mac,
                flow.dst_ip,
                flow.dst_port,
                latency * 1000,
            )
        else:
            # Below threshold: no autonomous action, ever. It waits for a human.
            if incident.state != IncidentState.AWAITING_APPROVAL:
                incident.state = IncidentState.AWAITING_APPROVAL
                incident.stamp("queued", "below auto-action threshold, awaiting analyst approval")
                self.approval_queue.append(incident.incident_id)
                self.stats_counters["queued_for_approval"] += 1

        self._persist(incident)
        await self._publish(incident)

        # Deliberation runs concurrently -- it must never gate the kill.
        task = asyncio.create_task(self._deliberate(incident, evidence))
        self._deliberations.add(task)
        task.add_done_callback(self._deliberations.discard)

    def _auto_action(self, decision) -> bool:
        min_severity = Severity(self.cfg.auto_action_min_severity).rank
        return (
            decision.verdict == Verdict.MALICIOUS
            and decision.confidence >= self.cfg.auto_action_threshold
            and decision.severity.rank >= min_severity
        )

    # --------------------------------------------------------- deliberation

    async def _deliberate(self, incident: Incident, evidence: dict[str, Any]) -> None:
        try:
            final, verdicts = await self.ai.adjudicate(evidence)
        except Exception:
            log.exception("adjudication failed for %s", incident.incident_id)
            return

        for v in verdicts:
            if v.tier != "heuristic":
                incident.verdicts.append(v)
        incident.final_verdict = final
        incident.stamp(
            "adjudicated",
            f"{final.tier}/{final.model}: {final.verdict.value} conf={final.confidence}",
        )

        if incident.state == IncidentState.ACTIONED and final.verdict == Verdict.BENIGN:
            # The chain overturned the fast path. Undo it and hand it to a human.
            self.response.rollback(incident, f"{final.tier} adjudicated benign")
            incident.state = IncidentState.AWAITING_APPROVAL
            incident.stamp("rolled_back", final.reasoning[:120])
            self.approval_queue.append(incident.incident_id)
            self.stats_counters["rollbacks"] += 1
        elif incident.state == IncidentState.ACTIONED:
            self.stats_counters["confirmed"] += 1
            incident.stamp("confirmed", f"{final.tier} confirmed containment")
        elif final.verdict in (Verdict.MALICIOUS,) and self._auto_action(final):
            # The chain escalated a queued event above the threshold.
            action = self.response.sever(incident, reason=f"{final.tier}: {final.reasoning[:100]}")
            incident.stamp("severed", f"post-adjudication, tcp_rst={action['tcp_rst']}")
            incident.state = IncidentState.ACTIONED
        elif final.verdict == Verdict.BENIGN:
            incident.state = IncidentState.DISMISSED
            incident.stamp("dismissed", final.reasoning[:120])
            self.stats_counters["dismissed"] += 1
        else:
            incident.state = IncidentState.ADJUDICATED

        self._persist(incident)
        await self._publish(incident)

    # ----------------------------------------------------------- housekeeping

    def _incident_for(self, flow: FlowEvent, msg: dict[str, Any]) -> Incident:
        incident_id = self.by_flow.get(flow.flow_id)
        if incident_id and incident_id in self.incidents:
            return self.incidents[incident_id]
        incident = Incident(incident_id=new_id("inc"), flow=flow)
        incident.flow.first_packet_at = flow.first_packet_at or flow.started_at
        incident.stamp("observed", f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
        self.incidents[incident.incident_id] = incident
        self.by_flow[flow.flow_id] = incident.incident_id
        self.stats_counters["incidents"] += 1
        return incident

    def _evidence(self, incident: Incident, msg: dict[str, Any]) -> dict[str, Any]:
        return {
            "incident_id": incident.incident_id,
            "flow": incident.flow.to_dict(),
            "mac": incident.mac,
            "identity": incident.identity,
            "method": msg.get("method"),
            "unattributed_reason": incident.unattributed_reason,
            "score": msg.get("score"),
            "tamper": self.tamper_by_mac.get(incident.mac or "", []),
            "shared_hosts": self.shared_hosts,
            "evidence_ids": [incident.flow.flow_id, incident.mac or "unattributed"],
        }

    def _persist(self, incident: Incident) -> None:
        try:
            self.graph.save_incident(incident)
        except Exception:
            log.exception("failed to persist %s", incident.incident_id)

    async def _publish(self, incident: Incident) -> None:
        await self.bus.publish(
            Topics.INCIDENT_UPDATE, {"type": "incident", "incident": incident.to_dict()}
        )

    def approve(self, incident_id: str) -> Optional[dict[str, Any]]:
        """Analyst approves containment for a queued incident."""
        incident = self.incidents.get(incident_id)
        if not incident:
            return None
        action = self.response.sever(incident, reason="analyst approved")
        incident.stamp("severed", "analyst approved")
        incident.state = IncidentState.ACTIONED
        self.graph.audit(incident_id, "approval", "analyst approved containment", tier="human")
        self._persist(incident)
        return action

    def dismiss(self, incident_id: str) -> bool:
        incident = self.incidents.get(incident_id)
        if not incident:
            return False
        incident.state = IncidentState.DISMISSED
        incident.stamp("dismissed", "analyst dismissed")
        self.graph.audit(incident_id, "approval", "analyst dismissed", tier="human")
        self._persist(incident)
        return True

    def stop(self) -> None:
        self.running = False

    def stats(self) -> dict[str, Any]:
        kills = [
            i.kill_latency
            for i in self.incidents.values()
            if i.kill_latency is not None
        ]
        return {
            **self.stats_counters,
            "open_incidents": sum(
                1
                for i in self.incidents.values()
                if i.state
                not in (IncidentState.ACTIONED, IncidentState.DISMISSED)
            ),
            "approval_queue": len(self.approval_queue),
            "kill_latency_ms": {
                "count": len(kills),
                "best": round(min(kills) * 1000, 2) if kills else None,
                "worst": round(max(kills) * 1000, 2) if kills else None,
                "mean": round(sum(kills) / len(kills) * 1000, 2) if kills else None,
                "budget_ms": self.cfg.kill_latency_budget_s * 1000,
            },
        }


def _score_from(block: dict[str, Any], flow: FlowEvent, mac: Optional[str]):
    from ..core.models import AnomalyScore

    return AnomalyScore(
        mac=mac,
        flow_id=flow.flow_id,
        score=float(block.get("score", 0.0)),
        severity=Severity(block.get("severity", "info")),
        features=block.get("features", {}),
        reasons=block.get("reasons", []),
        baseline_ready=bool(block.get("baseline_ready")),
    )
