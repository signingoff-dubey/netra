"""Shared test fixtures and helpers.

Tests avoid pytest-asyncio on purpose: every async case runs through
:func:`run` so the suite has no plugin dependency beyond pytest itself.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, TypeVar

import pytest

from netra.core.models import FlowEvent, Incident, new_id, now

T = TypeVar("T")


def run(coro: Awaitable[T]) -> T:
    """Run a coroutine to completion in a fresh event loop."""
    return asyncio.run(coro)  # type: ignore[arg-type]


def make_flow(
    *,
    dst_ip: str = "203.0.113.200",
    dst_port: int = 443,
    bytes_out: int = 40_000,
    duration_s: float = 1.0,
    src_ip: str = "10.0.4.10",
    src_port: int = 40001,
    public_ip: str = "203.0.113.7",
    label: str = "benign",
    mac: str | None = None,
) -> FlowEvent:
    """A wire-truth flow with sane defaults; override only what a test cares about."""
    started = now() - duration_s
    return FlowEvent(
        flow_id=new_id("flow"),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol="tcp",
        bytes_out=bytes_out,
        bytes_in=int(bytes_out * 0.05),
        packets=max(1, bytes_out // 1400),
        started_at=started,
        observed_at=started + duration_s,
        first_packet_at=started,
        public_ip=public_ip,
        mac=mac,
        label=label,
    )


def make_incident(flow: FlowEvent | None = None, mac: str | None = "aa:bb:cc:00:00:01") -> Incident:
    flow = flow or make_flow()
    return Incident(incident_id=new_id("inc"), flow=flow, mac=mac)


@pytest.fixture
def flow() -> FlowEvent:
    return make_flow()


@pytest.fixture
def incident() -> Incident:
    return make_incident()


def evidence_for(score: float, *, reasons: list[str] | None = None,
                 baseline_ready: bool = True, tamper: list[Any] | None = None) -> dict[str, Any]:
    """Minimal evidence bundle in the shape the triage tiers consume."""
    return {
        "incident_id": new_id("inc"),
        "score": {
            "score": score,
            "reasons": ["synthetic test reason"] if reasons is None else reasons,
            "baseline_ready": baseline_ready,
        },
        "tamper": tamper or [],
        "evidence_ids": ["ev-1"],
    }
