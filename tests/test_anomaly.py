"""Anomaly scoring: per-MAC baselining, and the explanations the tiers reason over."""

from __future__ import annotations

import pytest

from netra.agents.anomaly import (
    BEACON_MIN_CONTACTS,
    FANOUT_THRESHOLD,
    MIN_BASELINE_SAMPLES,
    AnomalyAgent,
    HostBaseline,
    _severity_for,
)
from netra.core.bus import MessageBus
from netra.core.models import Severity, now

from .conftest import make_flow

MAC = "aa:bb:cc:00:00:01"
BENIGN_DESTS = ["203.0.113.20", "203.0.113.21", "203.0.113.22"]


def agent_with_baseline(hour_of_day: int = 12, flows: int = MIN_BASELINE_SAMPLES + 10) -> AnomalyAgent:
    """An agent that has watched an identity behave normally for a while."""
    agent = AnomalyAgent(MessageBus(), hour_of_day=hour_of_day)
    agent.learning = True
    for i in range(flows):
        agent.score_flow(
            make_flow(
                dst_ip=BENIGN_DESTS[i % len(BENIGN_DESTS)],
                dst_port=443,
                bytes_out=30_000 + (i % 7) * 1_500,
                duration_s=1.0,
            ),
            MAC,
        )
    agent.learning = False
    return agent


def test_unbaselined_identity_is_damped_and_says_so():
    agent = AnomalyAgent(MessageBus(), hour_of_day=12)
    score = agent.score_flow(make_flow(bytes_out=40_000_000, dst_port=8443), MAC)
    assert not score.baseline_ready
    assert any("baseline incomplete" in r for r in score.reasons) or score.score == 0.0


def test_baseline_becomes_ready_after_enough_flows():
    agent = agent_with_baseline()
    assert agent.baselines[MAC].ready
    assert agent.stats()["baselined_identities"] == 1


def test_ordinary_traffic_stays_quiet():
    agent = agent_with_baseline()
    score = agent.score_flow(make_flow(dst_ip=BENIGN_DESTS[0], dst_port=443, bytes_out=32_000), MAC)
    assert score.score < 0.25
    assert score.severity is Severity.INFO


def test_bulk_transfer_to_a_new_destination_scores_high():
    agent = agent_with_baseline()
    score = agent.score_flow(
        make_flow(dst_ip="45.83.220.19", dst_port=8443, bytes_out=40_000_000, duration_s=1.0),
        MAC,
    )
    assert score.score >= 0.65
    assert score.severity.rank >= Severity.HIGH.rank


def test_score_carries_the_features_that_produced_it():
    agent = agent_with_baseline()
    score = agent.score_flow(
        make_flow(dst_ip="45.83.220.19", dst_port=8443, bytes_out=40_000_000), MAC
    )
    assert {"bytes_out", "rate_bps", "new_dest_rate", "unusual_port"} <= set(score.features)
    assert score.reasons and all(isinstance(r, str) for r in score.reasons)


def test_first_contact_and_unusual_port_are_named_in_the_reasons():
    agent = agent_with_baseline()
    score = agent.score_flow(make_flow(dst_ip="45.83.220.19", dst_port=4444, bytes_out=40_000), MAC)
    joined = " ".join(score.reasons)
    assert "never contacted by this identity before" in joined
    assert "4444" in joined


def test_off_hours_sharpens_an_existing_signal_but_never_creates_one():
    quiet = agent_with_baseline(hour_of_day=3)
    benign = quiet.score_flow(make_flow(dst_ip=BENIGN_DESTS[0], dst_port=443, bytes_out=31_000), MAC)
    assert "outside working hours" not in " ".join(benign.reasons)

    loud = quiet.score_flow(
        make_flow(dst_ip="45.83.220.19", dst_port=8443, bytes_out=20_000_000), MAC
    )
    assert "outside working hours" in " ".join(loud.reasons)


def test_fanout_across_new_destinations_reads_as_scanning():
    agent = agent_with_baseline()
    at = now()
    last = None
    for i in range(FANOUT_THRESHOLD + 2):
        last = agent.score_flow(
            make_flow(dst_ip=f"10.0.4.{100 + i}", dst_port=3389, bytes_out=1_200, duration_s=0.1),
            MAC,
        )
    assert last is not None
    assert any("scanning behaviour" in r for r in last.reasons)
    assert last.score >= 0.45
    assert at <= now()


def test_an_attack_cannot_teach_the_baseline_that_it_is_normal():
    agent = agent_with_baseline()
    before = agent.baselines[MAC].total_flows
    for _ in range(5):
        agent.score_flow(
            make_flow(dst_ip="45.83.220.19", dst_port=8443, bytes_out=40_000_000), MAC
        )
    assert agent.baselines[MAC].total_flows == before


def test_benign_flows_keep_training_the_baseline():
    agent = agent_with_baseline()
    before = agent.baselines[MAC].total_flows
    agent.score_flow(make_flow(dst_ip=BENIGN_DESTS[0], dst_port=443, bytes_out=30_500), MAC)
    assert agent.baselines[MAC].total_flows == before + 1


def test_identities_are_baselined_separately():
    agent = agent_with_baseline()
    other = "aa:bb:cc:00:00:09"
    score = agent.score_flow(make_flow(dst_ip=BENIGN_DESTS[0], dst_port=443, bytes_out=30_000), other)
    assert score.mac == other
    assert not score.baseline_ready
    assert agent.baselines[MAC].ready


def test_unattributed_flows_fall_back_to_the_global_baseline():
    agent = agent_with_baseline()
    score = agent.score_flow(make_flow(dst_ip=BENIGN_DESTS[0], bytes_out=30_000), None)
    assert score.mac is None
    assert agent.global_baseline.total_flows > 0


def test_beacon_regularity_flags_metronome_contact():
    baseline = HostBaseline()
    start = now() - 600
    for i in range(BEACON_MIN_CONTACTS + 3):
        baseline.dest_starts["45.83.220.19"].append(start + i * 30.0)
    assert baseline.beacon_regularity("45.83.220.19") > 0.9


def test_beacon_regularity_ignores_human_irregular_contact():
    baseline = HostBaseline()
    start = now() - 600
    for i, gap in enumerate([5.0, 41.0, 12.0, 90.0, 7.0, 66.0]):
        baseline.dest_starts["203.0.113.20"].append(start + sum([gap] * (i + 1)))
    assert baseline.beacon_regularity("203.0.113.20") == 0.0


def test_beacon_regularity_needs_enough_contacts():
    baseline = HostBaseline()
    baseline.dest_starts["45.83.220.19"].extend([now(), now() + 30])
    assert baseline.beacon_regularity("45.83.220.19") == 0.0


def test_z_score_is_zero_until_the_series_is_long_enough():
    baseline = HostBaseline()
    for _ in range(5):
        baseline.samples["bytes_out"].append(1_000.0)
    assert baseline.z("bytes_out", 10_000_000.0) == 0.0


def test_flat_baseline_cannot_dominate_the_score():
    baseline = HostBaseline()
    for _ in range(20):
        baseline.samples["bytes_out"].append(1_000.0)
    assert baseline.z("bytes_out", 10_000_000.0) <= 6.0


@pytest.mark.parametrize("score, severity", [
    (0.0, Severity.INFO),
    (0.3, Severity.LOW),
    (0.5, Severity.MEDIUM),
    (0.7, Severity.HIGH),
    (0.95, Severity.CRITICAL),
])
def test_severity_bands(score, severity):
    assert _severity_for(score) is severity


def test_scores_are_clamped_to_the_unit_interval():
    agent = agent_with_baseline(hour_of_day=3)
    score = agent.score_flow(
        make_flow(dst_ip="45.83.220.19", dst_port=4444, bytes_out=900_000_000, duration_s=0.1),
        MAC,
    )
    assert 0.0 <= score.score <= 1.0
