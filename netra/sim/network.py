"""Simulated network: several hosts behind one emulated NAT gateway.

This is what makes the attribution problem real in the demo -- every host's
traffic leaves under the same public IP, so the wire alone cannot say who sent
it. Nothing here touches a real NIC.
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from typing import Any, Optional

from ..core.models import new_id, now


def mac_for(index: int) -> str:
    """Deterministic locally-administered MAC, one per simulated host."""
    return "02:1a:%02x:%02x:%02x:%02x" % (0x4E, 0x54, index >> 8 & 0xFF, index & 0xFF)


@dataclass
class SimHost:
    mac: str
    ip: str
    hostname: str
    user: str
    switch_port: str
    sensor_impl: str = "python"
    agent_online: bool = True
    # When an agent is tampered with it keeps reporting but hides some flows.
    agent_hides_flows: bool = False
    dhcp_lease: dict[str, Any] = field(default_factory=dict)

    def lease(self) -> dict[str, Any]:
        if not self.dhcp_lease:
            self.dhcp_lease = {
                "ip": self.ip,
                "mac": self.mac,
                "hostname": self.hostname,
                "leased_at": now(),
                "expires_in": 3600,
            }
        return self.dhcp_lease


@dataclass
class SimFlow:
    """An in-progress simulated connection."""

    flow_id: str
    host: SimHost
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    label: str
    bytes_per_tick: int
    ticks_remaining: int
    process: str = "chrome.exe"
    pid: int = 0
    started_at: float = field(default_factory=now)
    bytes_out: int = 0
    bytes_in: int = 0
    packets: int = 0
    first_packet_at: Optional[float] = None
    severed: bool = False
    severed_at: Optional[float] = None
    sever_reason: str = ""
    # Set when the flow finishes naturally. Closed flows linger briefly so the
    # endpoint sensor can still report them as recently-closed sockets.
    ended_at: Optional[float] = None

    @property
    def closed(self) -> bool:
        return self.severed or self.ended_at is not None

    def closed_at(self) -> Optional[float]:
        return self.severed_at or self.ended_at

    def advance(self, jitter: random.Random) -> dict[str, Any]:
        """Emit one tick of traffic for this flow."""
        if self.first_packet_at is None:
            self.first_packet_at = now()
        out = max(1, int(self.bytes_per_tick * jitter.uniform(0.8, 1.2)))
        self.bytes_out += out
        self.bytes_in += max(1, out // 40)
        self.packets += max(1, out // 1400)
        self.ticks_remaining -= 1
        return {
            "flow_id": self.flow_id,
            "mac_truth": self.host.mac,
            "src_ip": self.host.ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "packets": self.packets,
            "started_at": self.started_at,
            "first_packet_at": self.first_packet_at,
            "label": self.label,
            "process": self.process,
            "pid": self.pid,
        }


class SimNetwork:
    """Hosts, DHCP/ARP state, a NAT gateway, and the wire the tap agent reads."""

    TICK = 0.05  # 50ms -- fine enough to measure a sub-second kill
    CLOSED_RETENTION_S = 5.0  # how long closed flows stay visible to sensors

    def __init__(self, host_count: int = 8, seed: int = 1337, public_ip: str = "203.0.113.7") -> None:
        self.rng = random.Random(seed)
        self.public_ip = public_ip
        self.hosts: dict[str, SimHost] = {}
        self.flows: dict[str, SimFlow] = {}
        self.nat_table: dict[tuple, str] = {}  # (public_ip, public_port) -> internal ip
        self.blocked_macs: set[str] = set()
        self.wire: asyncio.Queue = asyncio.Queue()
        self.running = False
        self._next_port = 40000
        self._tick_count = 0

        impls = ["python", "go", "rust"]
        names = ["finance", "eng", "hr", "sales", "ops", "legal", "design", "support"]
        for i in range(host_count):
            mac = mac_for(i + 1)
            self.hosts[mac] = SimHost(
                mac=mac,
                ip=f"10.0.4.{10 + i}",
                hostname=f"{names[i % len(names)]}-{i + 1:02d}",
                user=f"user{i + 1:02d}",
                switch_port=f"GigabitEthernet1/0/{i + 1}",
                sensor_impl=impls[i % len(impls)],
            )

    # ------------------------------------------------------------------ state

    def host_list(self) -> list[SimHost]:
        return list(self.hosts.values())

    def host_by_name(self, name: str) -> Optional[SimHost]:
        for h in self.hosts.values():
            if h.hostname == name or h.mac == name or h.ip == name:
                return h
        return None

    def arp_table(self) -> dict[str, str]:
        return {h.ip: h.mac for h in self.hosts.values()}

    def dhcp_leases(self) -> list[dict[str, Any]]:
        return [h.lease() for h in self.hosts.values()]

    # ------------------------------------------------------------------ flows

    def alloc_port(self) -> int:
        self._next_port += 1
        if self._next_port > 60000:
            self._next_port = 40000
        return self._next_port

    def start_flow(
        self,
        host: SimHost,
        dst_ip: str,
        dst_port: int,
        bytes_per_tick: int,
        ticks: int,
        label: str = "benign",
        protocol: str = "tcp",
        process: str = "chrome.exe",
    ) -> SimFlow:
        if host.mac in self.blocked_macs:
            raise ConnectionRefusedError(f"{host.mac} is quarantined")
        port = self.alloc_port()
        flow = SimFlow(
            flow_id=new_id("flow"),
            host=host,
            src_port=port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            label=label,
            bytes_per_tick=bytes_per_tick,
            ticks_remaining=ticks,
            process=process,
            pid=self.rng.randint(1000, 9999),
        )
        # NAT: every host leaves under the same public IP. This is the blind spot.
        self.nat_table[(self.public_ip, port)] = host.ip
        self.flows[flow.flow_id] = flow
        return flow

    def sever(self, flow_id: str, reason: str) -> bool:
        flow = self.flows.get(flow_id)
        if not flow or flow.closed:
            return False
        flow.severed = True
        flow.severed_at = now()
        flow.sever_reason = reason
        flow.ticks_remaining = 0
        return True

    def sever_by_mac(self, mac: str, reason: str) -> int:
        return sum(
            1
            for f in list(self.flows.values())
            if f.host.mac == mac and not f.closed and self.sever(f.flow_id, reason)
        )

    def quarantine(self, mac: str) -> None:
        self.blocked_macs.add(mac)

    def internal_ip_for(self, public_port: int) -> Optional[str]:
        return self.nat_table.get((self.public_ip, public_port))

    # ------------------------------------------------------------------- loop

    async def run(self) -> None:
        """Advance every active flow and push observations onto the wire."""
        self.running = True
        while self.running:
            self._tick_count += 1
            cutoff = now() - self.CLOSED_RETENTION_S
            for flow in list(self.flows.values()):
                if flow.closed:
                    if (flow.closed_at() or 0) < cutoff:
                        self.flows.pop(flow.flow_id, None)
                    continue
                if flow.ticks_remaining <= 0:
                    flow.ended_at = now()
                    continue
                observation = flow.advance(self.rng)
                # The wire sees the post-NAT view: shared public IP, no MAC.
                observation["public_ip"] = self.public_ip
                observation["public_port"] = flow.src_port
                await self.wire.put(observation)
            await asyncio.sleep(self.TICK)

    def stop(self) -> None:
        self.running = False

    def stats(self) -> dict[str, Any]:
        return {
            "hosts": len(self.hosts),
            "active_flows": sum(1 for f in self.flows.values() if not f.closed),
            "public_ip": self.public_ip,
            "blocked_macs": sorted(self.blocked_macs),
            "ticks": self._tick_count,
        }
