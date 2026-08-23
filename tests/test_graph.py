"""Identity graph: the joins that unmask a shared egress, and the durable record."""

from __future__ import annotations

import pytest

from netra.core.models import IncidentState, Severity, TriageVerdict, Verdict
from netra.storage.graph import IdentityEdge, IdentityGraph

from .conftest import make_flow, make_incident

MAC = "aa:bb:cc:00:00:01"
OTHER_MAC = "aa:bb:cc:00:00:02"


@pytest.fixture
def graph():
    g = IdentityGraph(":memory:")
    yield g
    g.close()


def test_socket_binding_wins_over_ip(graph):
    graph.index_ip("10.0.4.10", OTHER_MAC)
    graph.index_socket("10.0.4.10", 40001, MAC)
    mac, method = graph.resolve("10.0.4.10", 40001)
    assert (mac, method) == (MAC, "process_socket")


def test_ip_resolves_via_lease_when_no_socket_is_indexed(graph):
    graph.index_ip("10.0.4.11", MAC)
    mac, method = graph.resolve("10.0.4.11", 51999)
    assert (mac, method) == (MAC, "dhcp_arp_lease")


def test_nat_port_unmasks_a_shared_public_ip(graph):
    """The join NETRA exists for: only the shared egress IP is on the wire."""
    graph.index_socket("10.0.4.10", 40001, MAC)
    mac, method = graph.resolve("203.0.113.7", 40001)
    assert (mac, method) == (MAC, "nat_port_unmask")


def test_unresolvable_flow_reports_a_reason_never_a_silent_none(graph):
    mac, method = graph.resolve("198.51.100.4", 1234)
    assert mac is None
    assert method == "no_identity_edge_for_source"


def test_forget_host_clears_every_fast_path_index(graph):
    graph.upsert_identity(MAC, hostname="finance-01", ip="10.0.4.10")
    graph.index_socket("10.0.4.10", 40001, MAC)
    graph.forget_host(MAC)
    assert graph.resolve("10.0.4.10", 40001) == (None, "no_identity_edge_for_source")
    assert graph.resolve("203.0.113.7", 40001) == (None, "no_identity_edge_for_source")


def test_upsert_identity_merges_rather_than_overwrites(graph):
    graph.upsert_identity(MAC, hostname="finance-01", ip="10.0.4.10")
    graph.upsert_identity(MAC, user="user01", switch_port="GigabitEthernet1/0/1")
    identity = graph.identity_of(MAC)
    assert identity["hostname"] == "finance-01"
    assert identity["ip"] == "10.0.4.10"
    assert identity["user"] == "user01"
    assert identity["switch_port"] == "GigabitEthernet1/0/1"


def test_upsert_identity_indexes_the_ip(graph):
    graph.upsert_identity(MAC, ip="10.0.4.10")
    assert graph.resolve("10.0.4.10")[0] == MAC


def test_edges_are_deduplicated_and_keep_the_highest_confidence(graph):
    graph.upsert_identity(MAC, ip="10.0.4.10")
    graph.add_edge(IdentityEdge(MAC, "dhcp", "10.0.4.10", 0.6, "endpoint"))
    graph.add_edge(IdentityEdge(MAC, "dhcp", "10.0.4.10", 0.9, "tap"))
    edges = [e for e in graph.edges_of(MAC) if e["kind"] == "dhcp"]
    assert len(edges) == 1
    assert edges[0]["confidence"] == pytest.approx(0.9)


def test_incident_round_trips_through_sqlite(graph):
    incident = make_incident(make_flow(bytes_out=1_500_000, dst_port=8443))
    incident.state = IncidentState.ACTIONED
    incident.final_verdict = TriageVerdict(
        verdict=Verdict.MALICIOUS, severity=Severity.CRITICAL, confidence=0.95,
        reasoning="bulk transfer to first-contact destination", evidence_ids=["ev-1"],
        tier="heuristic", model="netra-rules-v1", latency_ms=0.4,
    )
    graph.save_incident(incident)

    stored = graph.get_incident(incident.incident_id)
    assert stored is not None
    assert stored["mac"] == incident.mac
    assert stored["state"] == "actioned"
    assert stored["final_verdict"]["verdict"] == "malicious"
    assert stored["flow"]["bytes_out"] == 1_500_000


def test_saving_the_same_incident_twice_updates_in_place(graph):
    incident = make_incident()
    graph.save_incident(incident)
    incident.state = IncidentState.DISMISSED
    graph.save_incident(incident)
    assert graph.stats()["incidents"] == 1
    assert graph.get_incident(incident.incident_id)["state"] == "dismissed"


def test_recent_incidents_is_newest_first(graph):
    first = make_incident()
    second = make_incident()
    second.created_at = first.created_at + 10
    graph.save_incident(first)
    graph.save_incident(second)
    recent = graph.recent_incidents(limit=10)
    assert [r["incident_id"] for r in recent] == [second.incident_id, first.incident_id]


def test_audit_trail_is_ordered_and_scoped_to_one_incident(graph):
    graph.audit("inc-1", "verdict", "heuristic decided", tier="heuristic", model="netra-rules-v1")
    graph.audit("inc-1", "action", "severed flow")
    graph.audit("inc-2", "verdict", "unrelated incident")

    trail = graph.audit_trail("inc-1")
    assert [row["kind"] for row in trail] == ["verdict", "action"]
    assert trail[0]["tier"] == "heuristic"


def test_stats_counts_records_and_fast_path_entries(graph):
    graph.upsert_identity(MAC, ip="10.0.4.10")
    graph.index_socket("10.0.4.10", 40001, MAC)
    graph.add_edge(IdentityEdge(MAC, "arp", "10.0.4.10", 0.8, "endpoint"))
    graph.save_incident(make_incident())

    stats = graph.stats()
    assert stats["identities"] == 1
    assert stats["incidents"] == 1
    assert stats["edges"] == 1
    assert stats["fast_index_sockets"] == 1
    assert stats["fast_index_ports"] == 1
