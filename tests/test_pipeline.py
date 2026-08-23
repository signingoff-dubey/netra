"""End-to-end: sensing -> attribution -> scoring -> triage -> containment.

These cases drive the real mesh over the emulated network, so they are slower
than the unit suite. Skip them with ``-m "not slow"``.
"""

from __future__ import annotations

import asyncio

import pytest

from netra.config import CONFIG
from netra.core.models import IncidentState
from netra.mesh import Mesh

from .conftest import run

pytestmark = pytest.mark.slow

BASELINE_S = 8.0
DWELL_S = 6.0


async def _run_attack(name: str, hosts: int = 8) -> dict:
    """Fire one attack against a fresh mesh and return everything worth asserting."""
    mesh = Mesh(hosts=hosts, db_path=":memory:")
    try:
        await mesh.start()
        await mesh.warm_baseline(seconds=BASELINE_S)
        await mesh.keep_benign_running()
        fired = await mesh.fire(name)
        await asyncio.sleep(DWELL_S)

        incidents = mesh.incidents_for_flows(fired["flow_ids"])
        all_incidents = list(mesh.orchestrator.incidents.values())
        return {
            "fired": fired,
            "incidents": incidents,
            "attributed": [i for i in incidents if i.mac == fired["mac"]],
            "severed": [i for i in incidents if i.kill_latency is not None],
            "benign_kills": [
                i for i in all_incidents
                if i.kill_latency is not None and i.flow.label == "benign"
            ],
            "tamper": [e for e in mesh.events if e.get("type") == "tamper"],
            "stats": mesh.stats(),
            "graph": mesh.graph,
            "all_incidents": all_incidents,
        }
    finally:
        await mesh.stop()


@pytest.fixture(scope="module")
def exfil() -> dict:
    return run(_run_attack("bulk_exfil"))


@pytest.fixture(scope="module")
def killed_agent() -> dict:
    return run(_run_attack("agent_kill"))


# ------------------------------------------------------------------ baseline

def test_the_mesh_builds_a_baseline_and_sees_traffic(exfil):
    stats = exfil["stats"]
    assert stats["tap"]["flows_seen"] > 0
    assert stats["anomaly"]["baselined_identities"] > 0
    assert stats["correlation"]["resolved"] > 0
    assert stats["correlation"]["attribution_rate"] > 0.5


# --------------------------------------------------------------- attribution

def test_exfiltration_behind_shared_egress_is_attributed_to_the_right_mac(exfil):
    assert exfil["attributed"], "attack flow was not attributed to the attacking host"
    incident = exfil["attributed"][0]
    assert incident.mac == exfil["fired"]["mac"]
    assert incident.identity.get("hostname") == exfil["fired"]["host"]


def test_the_wire_only_ever_showed_the_shared_public_ip(exfil):
    incident = exfil["attributed"][0]
    assert incident.flow.public_ip
    assert incident.flow.public_ip != incident.flow.src_ip


def test_an_attributed_incident_carries_its_evidence(exfil):
    incident = exfil["attributed"][0]
    assert incident.score is not None
    assert incident.score.score >= exfil["fired"]["expect"]["min_score"]
    assert incident.score.reasons
    assert incident.verdicts, "no tier produced a verdict"
    assert incident.final_verdict is not None


# ---------------------------------------------------------------- containment

def test_the_malicious_flow_is_severed(exfil):
    assert exfil["severed"], "malicious flow was never severed"
    incident = exfil["severed"][0]
    assert incident.state is IncidentState.ACTIONED
    assert any(a.get("action") in {"tcp_rst", "firewall_block"} for a in incident.actions)


def test_first_packet_to_kill_stays_inside_the_budget(exfil):
    fastest = min(i.kill_latency for i in exfil["severed"])
    assert fastest <= CONFIG.response.kill_latency_budget_s, (
        f"kill took {fastest * 1000:.0f}ms, budget is "
        f"{CONFIG.response.kill_latency_budget_s * 1000:.0f}ms"
    )


def test_benign_traffic_is_never_severed(exfil):
    assert exfil["benign_kills"] == [], "false positive: a benign flow was killed"


def test_the_latency_breakdown_is_recorded_stage_by_stage(exfil):
    incident = exfil["severed"][0]
    breakdown = incident.latency_breakdown()
    stages = [s["stage"] for s in breakdown]
    assert "severed" in stages
    assert breakdown == sorted(breakdown, key=lambda s: s["since_first_packet_ms"])


# ---------------------------------------------------------------- durability

def test_incidents_are_persisted_with_their_verdicts(exfil):
    incident = exfil["attributed"][0]
    stored = exfil["graph"].get_incident(incident.incident_id)
    assert stored is not None
    assert stored["mac"] == incident.mac
    assert stored["final_verdict"] is not None


def test_every_decision_leaves_an_audit_trail(exfil):
    incident = exfil["severed"][0]
    trail = exfil["graph"].audit_trail(incident.incident_id)
    kinds = {row["kind"] for row in trail}
    assert "model_call" in kinds  # the heuristic tier audits like any other
    assert "action" in kinds


def test_the_identity_graph_holds_the_hosts_it_has_seen(exfil):
    identities = exfil["graph"].all_identities()
    assert len(identities) >= 1
    assert all(i["mac"] for i in identities)


# -------------------------------------------------------------------- tamper

def test_a_silenced_sensor_raises_a_tamper_signal(killed_agent):
    assert killed_agent["tamper"], "a stopped sensor produced no tamper signal"
    kinds = {e["signal"]["kind"] for e in killed_agent["tamper"]}
    assert "silence" in kinds


def test_the_tamper_signal_names_the_host_it_came_from(killed_agent):
    macs = {e["signal"]["mac"] for e in killed_agent["tamper"]}
    assert killed_agent["fired"]["mac"] in macs


def test_hiding_the_agent_does_not_hide_the_flow(killed_agent):
    """Wire truth is independent of the endpoint, so the attack is still caught."""
    assert killed_agent["attributed"] or killed_agent["severed"]
