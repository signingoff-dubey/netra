"""Containment: severing, quarantine, rollback, and the audit record behind each."""

from __future__ import annotations

import pytest

from netra.agents.response import ResponseAgent
from netra.config import ResponseConfig
from netra.core.models import ResponseAction, Severity, TriageVerdict, Verdict
from netra.sim.network import SimNetwork
from netra.storage.graph import IdentityGraph

from .conftest import make_flow, make_incident


@pytest.fixture
def net() -> SimNetwork:
    return SimNetwork(host_count=4, seed=99)


@pytest.fixture
def graph():
    g = IdentityGraph(":memory:")
    yield g
    g.close()


def incident_on(net: SimNetwork, *, label: str = "exfil"):
    """An incident whose flow really exists on the emulated wire."""
    host = net.host_list()[0]
    sim_flow = net.start_flow(host, "45.83.220.19", 8443, bytes_per_tick=1_500_000,
                              ticks=20, label=label)
    flow = make_flow(src_ip=host.ip, src_port=sim_flow.src_port,
                     dst_ip="45.83.220.19", dst_port=8443, label=label)
    flow.flow_id = sim_flow.flow_id
    return make_incident(flow, mac=host.mac), sim_flow


def test_sever_kills_the_flow_on_the_wire(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, sim_flow = incident_on(net)

    action = agent.sever(incident, "score 0.97, malicious/critical")

    assert action["tcp_rst"] is True
    assert action["firewall"] is True
    assert action["action"] == ResponseAction.TCP_RST.value
    assert sim_flow.severed is True
    assert sim_flow.closed


def test_sever_is_recorded_on_the_incident_and_the_agent(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, _ = incident_on(net)
    agent.sever(incident, "test")
    assert len(incident.actions) == 1
    assert agent.stats()["actions"] == 1
    assert agent.stats()["firewall_rules"] == 1


def test_sever_names_the_target_and_the_reason(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, _ = incident_on(net)
    action = agent.sever(incident, "beaconing to known C2")
    assert action["target"] == "45.83.220.19:8443"
    assert action["reason"] == "beaconing to known C2"
    assert action["mode"] == "simulated"


def test_sever_stays_cheap_enough_for_the_fast_path(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, _ = incident_on(net)
    action = agent.sever(incident, "test")
    assert action["took_ms"] < 100


def test_severing_an_already_closed_flow_reports_rst_failure_not_a_crash(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, sim_flow = incident_on(net)
    net.sever(sim_flow.flow_id, "already gone")

    action = agent.sever(incident, "second attempt")
    assert action["tcp_rst"] is False
    assert action["firewall"] is True  # the durable block still lands


def test_simulated_mode_without_a_network_does_not_claim_a_kill():
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=None)
    action = agent.sever(make_incident(), "test")
    assert action["tcp_rst"] is False
    assert action["action"] == ResponseAction.FIREWALL_BLOCK.value


def test_quarantine_blocks_the_mac_and_severs_everything_it_has_open(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, sim_flow = incident_on(net)
    host = net.host_list()[0]
    second = net.start_flow(host, "203.0.113.20", 443, bytes_per_tick=1_000, ticks=50)

    action = agent.quarantine(incident, "repeat offender")

    assert action["ok"] is True
    assert host.mac in net.blocked_macs
    assert sim_flow.closed and second.closed
    assert host.mac in agent.stats()["quarantined"]


def test_a_quarantined_host_cannot_open_new_flows(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, _ = incident_on(net)
    agent.quarantine(incident, "test")
    host = net.host_list()[0]
    with pytest.raises(ConnectionRefusedError):
        net.start_flow(host, "203.0.113.20", 443, bytes_per_tick=1_000, ticks=5)


def test_quarantine_without_a_mac_is_reported_as_not_done(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident = make_incident(mac=None)
    action = agent.quarantine(incident, "unattributed")
    assert action["ok"] is False
    assert net.blocked_macs == set()


def test_rollback_lifts_containment_after_a_tier_overturns_the_fast_path(net):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net)
    incident, _ = incident_on(net)
    agent.sever(incident, "fast path")
    agent.quarantine(incident, "fast path")

    agent.rollback(incident, "adjudication tier says benign")

    assert agent.firewall_rules == []
    assert incident.mac not in agent.quarantined
    assert incident.mac not in net.blocked_macs
    assert all(a["rolled_back"] for a in incident.actions if "rolled_back" in a)


def test_every_action_is_written_to_the_audit_trail(net, graph):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net, graph=graph)
    incident, _ = incident_on(net)
    incident.final_verdict = TriageVerdict(
        verdict=Verdict.MALICIOUS, severity=Severity.CRITICAL, confidence=0.97,
        reasoning="bulk exfiltration", evidence_ids=[], tier="local",
        model="qwen2.5:7b", latency_ms=740.0,
    )
    agent.sever(incident, "confidence 0.97")

    trail = graph.audit_trail(incident.incident_id)
    assert len(trail) == 1
    assert trail[0]["kind"] == "action"
    assert trail[0]["tier"] == "local"
    assert "severed" in trail[0]["detail"]


def test_fast_path_actions_are_audited_as_fast_path(net, graph):
    agent = ResponseAgent(ResponseConfig(mode="simulated"), net=net, graph=graph)
    incident, _ = incident_on(net)
    agent.sever(incident, "deterministic rules")
    assert graph.audit_trail(incident.incident_id)[0]["tier"] == "fast_path"


def test_thresholds_come_from_configuration():
    cfg = ResponseConfig()
    assert 0.0 < cfg.auto_action_threshold <= 1.0
    assert cfg.auto_action_min_severity in {"low", "medium", "high", "critical"}
    assert cfg.kill_latency_budget_s > 0
    assert cfg.mode == "simulated"  # real containment is never the default
