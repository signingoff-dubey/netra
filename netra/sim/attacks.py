"""Prewritten attack scripts (PRD FR19).

Each scenario is committed, replayable, and paired with an expected-detection
assertion, so "did NETRA catch it?" is a test result and not an opinion. The
conformance of these expectations is checked in ``tests/test_detection.py``.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

from .network import SimHost, SimNetwork

# Destinations that never appear in benign traffic.
EXFIL_DEST = "185.199.108.153"
C2_DEST = "45.83.220.19"


@dataclass
class Expectation:
    """What NETRA must do for this scenario to count as detected."""

    min_score: float
    must_attribute: bool = True
    must_sever: bool = True
    must_raise_tamper: bool = False


@dataclass
class Attack:
    name: str
    description: str
    run: Callable[[SimNetwork, SimHost], Awaitable[dict[str, Any]]]
    expect: Expectation


async def bulk_exfil(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """40MB to a destination this host has never contacted, as fast as it goes."""
    flow = net.start_flow(
        host=host,
        dst_ip=EXFIL_DEST,
        dst_port=8443,
        bytes_per_tick=2_000_000,  # ~40MB/s at a 50ms tick
        ticks=40,
        label="exfil",
        process="powershell.exe",
    )
    return {"flow_ids": [flow.flow_id], "primary": flow.flow_id}


async def slow_beacon(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """Small, metronome-regular check-ins to a C2 host -- volume stays low."""
    flow_ids = []
    for _ in range(10):
        flow = net.start_flow(
            host=host,
            dst_ip=C2_DEST,
            dst_port=4444,
            bytes_per_tick=1_200,
            ticks=2,
            label="beacon",
            process="svchost.exe",
        )
        flow_ids.append(flow.flow_id)
        await asyncio.sleep(0.15)  # deliberately regular: that regularity is the tell
    return {"flow_ids": flow_ids, "primary": flow_ids[-1]}


async def lateral_scan(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """Sweep internal hosts on admin ports -- many new destinations, little data."""
    flow_ids = []
    for i in range(12):
        for port in (22, 445, 3389):
            flow = net.start_flow(
                host=host,
                dst_ip=f"10.0.4.{100 + i}",
                dst_port=port,
                bytes_per_tick=400,
                ticks=1,
                label="lateral",
                process="nmap.exe",
            )
            flow_ids.append(flow.flow_id)
        await asyncio.sleep(0.05)
    return {"flow_ids": flow_ids, "primary": flow_ids[-1]}


async def off_hours_transfer(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """A large upload at 03:00 -- same bytes, very different context."""
    flow = net.start_flow(
        host=host,
        dst_ip=EXFIL_DEST,
        dst_port=21,
        bytes_per_tick=800_000,
        ticks=25,
        label="exfil",
        process="ftp.exe",
    )
    return {"flow_ids": [flow.flow_id], "primary": flow.flow_id, "force_hour": 3}


async def agent_tamper(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """The attacker blinds the sensor, then exfiltrates.

    The endpoint agent keeps heartbeating but omits the malicious socket. The tap
    still sees it, and the divergence is itself the signal.
    """
    host.agent_hides_flows = True
    await asyncio.sleep(0.3)
    flow = net.start_flow(
        host=host,
        dst_ip=EXFIL_DEST,
        dst_port=9001,
        bytes_per_tick=900_000,
        ticks=30,
        label="exfil",
        process="rundll32.exe",
    )
    return {"flow_ids": [flow.flow_id], "primary": flow.flow_id, "tampered": True}


async def agent_kill(net: SimNetwork, host: SimHost) -> dict[str, Any]:
    """The attacker stops the sensor outright. Silence must raise an incident."""
    host.agent_online = False
    await asyncio.sleep(2.0)
    flow = net.start_flow(
        host=host,
        dst_ip=EXFIL_DEST,
        dst_port=8443,
        bytes_per_tick=1_500_000,
        ticks=25,
        label="exfil",
        process="cmd.exe",
    )
    return {"flow_ids": [flow.flow_id], "primary": flow.flow_id, "agent_killed": True}


ATTACKS: dict[str, Attack] = {
    "bulk_exfil": Attack(
        name="bulk_exfil",
        description="40MB burst to a never-before-seen destination on a non-standard port",
        run=bulk_exfil,
        expect=Expectation(min_score=0.6),
    ),
    "slow_beacon": Attack(
        name="slow_beacon",
        description="Low-volume C2 check-ins at metronome-regular intervals",
        run=slow_beacon,
        expect=Expectation(min_score=0.3, must_sever=False),
    ),
    "lateral_scan": Attack(
        name="lateral_scan",
        description="Internal sweep across admin ports on many new hosts",
        run=lateral_scan,
        expect=Expectation(min_score=0.3, must_sever=False),
    ),
    "off_hours_transfer": Attack(
        name="off_hours_transfer",
        description="Large FTP upload at 03:00",
        run=off_hours_transfer,
        expect=Expectation(min_score=0.6),
    ),
    "agent_tamper": Attack(
        name="agent_tamper",
        description="Sensor hides the malicious socket; the tap sees it anyway",
        run=agent_tamper,
        expect=Expectation(min_score=0.6, must_raise_tamper=True),
    ),
    "agent_kill": Attack(
        name="agent_kill",
        description="Sensor stopped entirely; silence must raise a tamper signal",
        run=agent_kill,
        expect=Expectation(min_score=0.6, must_raise_tamper=True),
    ),
}


def get(name: str) -> Attack:
    if name not in ATTACKS:
        raise KeyError(f"unknown attack {name!r}; available: {', '.join(sorted(ATTACKS))}")
    return ATTACKS[name]
