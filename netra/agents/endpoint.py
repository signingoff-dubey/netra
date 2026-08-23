"""Endpoint sensor agent -- host truth (Python reference build).

This is the reference implementation of the sensor wire contract (PRD FR2). The
Go and Rust builds under ``sensors/`` emit the identical
:class:`~netra.core.models.EndpointReport` shape and are held to the same
conformance suite in ``tests/test_sensor_conformance.py``.

Two modes:
  * ``sim``  -- reports on behalf of a simulated host (default; used in demos)
  * ``host`` -- reports real local process/socket/MAC/ARP state via psutil
"""

from __future__ import annotations

import asyncio
import logging
import platform
import socket
from typing import Any, Optional

from ..core.bus import MessageBus, Topics
from ..core.models import (
    WIRE_CONTRACT_VERSION,
    EndpointReport,
    ProcessBinding,
    new_id,
    now,
)

log = logging.getLogger("netra.endpoint")

# Fast enough that every flow lasting more than a couple of ticks appears in at
# least one report -- otherwise an ordinary short flow looks like concealment.
HEARTBEAT_S = 0.1

# How long a closed socket keeps appearing in reports.
RECENT_SOCKET_WINDOW_S = 3.0


class EndpointAgent:
    """Reports process<->socket bindings, MAC, and local ARP/DHCP state."""

    def __init__(
        self,
        bus: MessageBus,
        sim_host=None,
        net=None,
        mode: str = "sim",
        implementation: str = "python",
    ) -> None:
        self.bus = bus
        self.sim_host = sim_host
        self.net = net
        self.mode = mode
        self.implementation = implementation
        self.agent_id = new_id("agent")
        self.running = False
        self.reports_sent = 0

    async def run(self) -> None:
        self.running = True
        while self.running:
            report = self.collect()
            # A tampered or stopped agent produces silence -- which the
            # correlation agent turns into a tamper signal rather than a gap.
            if report is not None:
                self.reports_sent += 1
                await self.bus.publish(Topics.ENDPOINT_REPORT, report.to_dict())
            await asyncio.sleep(HEARTBEAT_S)

    def collect(self) -> Optional[EndpointReport]:
        return self._collect_sim() if self.mode == "sim" else self._collect_host()

    # ---------------------------------------------------------------- sim mode

    def _collect_sim(self) -> Optional[EndpointReport]:
        host = self.sim_host
        if host is None or self.net is None:
            raise RuntimeError("sim mode requires a SimHost and a SimNetwork")
        if not host.agent_online:
            return None  # agent killed: silence is the signal

        bindings: list[ProcessBinding] = []
        recent: list[ProcessBinding] = []
        cutoff = now() - RECENT_SOCKET_WINDOW_S
        for flow in self.net.flows.values():
            if flow.host.mac != host.mac:
                continue
            # A tampered agent keeps reporting but omits its malicious flows --
            # from the live list and the recently-closed list alike. The tap
            # sees them regardless, and that divergence is the tell.
            if host.agent_hides_flows and flow.label != "benign":
                continue
            binding = ProcessBinding(
                pid=flow.pid,
                process=flow.process,
                local_ip=host.ip,
                local_port=flow.src_port,
                remote_ip=flow.dst_ip,
                remote_port=flow.dst_port,
                protocol=flow.protocol,
            )
            if flow.closed:
                if (flow.closed_at() or 0) >= cutoff:
                    recent.append(binding)
            else:
                bindings.append(binding)

        return EndpointReport(
            contract_version=WIRE_CONTRACT_VERSION,
            agent_id=self.agent_id,
            implementation=self.implementation,
            hostname=host.hostname,
            mac=host.mac,
            ip=host.ip,
            reported_at=now(),
            bindings=bindings,
            recent_bindings=recent,
            arp_table=self.net.arp_table(),
            dhcp_lease=host.lease(),
            user=host.user,
        )

    # --------------------------------------------------------------- host mode

    def _collect_host(self) -> EndpointReport:
        import psutil

        mac, ip = self._primary_interface()
        bindings = []
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr or not conn.laddr:
                continue
            try:
                name = psutil.Process(conn.pid).name() if conn.pid else "unknown"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                name = "unknown"
            bindings.append(
                ProcessBinding(
                    pid=conn.pid or 0,
                    process=name,
                    local_ip=conn.laddr.ip,
                    local_port=conn.laddr.port,
                    remote_ip=conn.raddr.ip,
                    remote_port=conn.raddr.port,
                    protocol="tcp" if conn.type == socket.SOCK_STREAM else "udp",
                )
            )

        return EndpointReport(
            contract_version=WIRE_CONTRACT_VERSION,
            agent_id=self.agent_id,
            implementation=self.implementation,
            hostname=platform.node(),
            mac=mac,
            ip=ip,
            reported_at=now(),
            bindings=bindings,
            arp_table=self._arp_table(),
            dhcp_lease=None,
            user=None,
        )

    @staticmethod
    def _primary_interface() -> tuple[str, str]:
        import psutil

        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        for name, entries in addrs.items():
            if not stats.get(name) or not stats[name].isup:
                continue
            mac = ip = None
            for entry in entries:
                if entry.family == psutil.AF_LINK and entry.address:
                    mac = entry.address.lower().replace("-", ":")
                elif entry.family == socket.AF_INET and not entry.address.startswith("127."):
                    ip = entry.address
            if mac and ip:
                return mac, ip
        return "00:00:00:00:00:00", "127.0.0.1"

    @staticmethod
    def _arp_table() -> dict[str, str]:
        """Best-effort ARP read. Empty on platforms where it is unavailable."""
        import re
        import subprocess

        try:
            out = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=3
            ).stdout
        except Exception:
            return {}
        table: dict[str, str] = {}
        for line in out.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", line)
            if m:
                table[m.group(1)] = m.group(2).lower().replace("-", ":")
        return table

    def stop(self) -> None:
        self.running = False
