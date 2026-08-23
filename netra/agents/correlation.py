"""Correlation agent -- identity fusion.

Joins MAC <-> switch port <-> DHCP lease <-> ARP cache <-> observed 5-tuple, and
answers the only question the wire cannot: which device is behind this flow.

It also cross-validates the two feeds. An endpoint agent that goes silent, or
one whose reported sockets diverge from wire truth, produces a tamper signal
rather than a blind spot (PRD FR6).
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from collections import defaultdict

from ..core.bus import MessageBus, Topics
from ..core.models import FlowEvent, Severity, TamperSignal, now
from ..storage.graph import IdentityEdge, IdentityGraph

log = logging.getLogger("netra.correlation")

SILENCE_TIMEOUT_S = 1.0   # a sensor heartbeats every 100ms
WIRE_SOCKET_TTL_S = 6.0   # how long a wire-observed socket stays comparable
# Concealment is counted in missed opportunities, not elapsed time: a sensor
# that produced this many reports while the wire was watching one of its sockets
# -- and named the socket in none of them -- is hiding it. Timing races cannot
# manufacture that, and they cannot hide it either.
DIVERGENCE_MISSED_REPORTS = 3
# ...and only while the wire is still actively seeing that socket. Once traffic
# stops, an honest sensor legitimately drops the socket from its reports, so
# counting misses past this window would flag every closed connection.
DIVERGENCE_ACTIVE_WINDOW_S = 0.5


class CorrelationAgent:
    def __init__(self, bus: MessageBus, graph: IdentityGraph) -> None:
        self.bus = bus
        self.graph = graph
        self.running = False
        self.resolved = 0
        self.unattributed = 0
        self.tamper_signals = 0

        self._last_report: dict[str, float] = {}          # mac -> last report time
        self._reported_sockets: dict[str, set[tuple]] = {}  # mac -> {(ip, port)}
        self._silent: set[str] = set()
        self._pending_tamper: list[TamperSignal] = []
        # Sockets the wire has observed per MAC, with the time first seen. The
        # endpoint agent is expected to report each of these; anything still
        # missing after the grace window is a divergence.
        # mac -> socket -> {"first_seen", "last_seen", "missed"}
        self._wire_sockets: dict[str, dict[tuple, dict]] = defaultdict(dict)
        self._flagged_divergence: set[tuple] = set()

    async def run(self) -> None:
        self.running = True
        await asyncio.gather(
            self._consume_reports(),
            self._consume_flows(),
            self._watch_silence(),
        )

    # ------------------------------------------------------------- host truth

    async def _consume_reports(self) -> None:
        q = self.bus.subscribe(Topics.ENDPOINT_REPORT)
        while self.running:
            try:
                report = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            self._ingest_report(report)
            await self._drain_tamper()

    def _ingest_report(self, report: dict[str, Any]) -> None:
        mac = report["mac"]
        self._last_report[mac] = now()
        if mac in self._silent:
            self._silent.discard(mac)

        self.graph.upsert_identity(
            mac=mac, hostname=report.get("hostname"), ip=report.get("ip"), user=report.get("user")
        )
        self.graph.index_ip(report["ip"], mac)

        lease = report.get("dhcp_lease")
        if lease:
            self.graph.add_edge(
                IdentityEdge(mac, "dhcp_lease", str(lease.get("ip")), 0.95, "endpoint")
            )

        # ARP cache from this host contributes edges for every neighbour it knows.
        for ip, neighbour_mac in (report.get("arp_table") or {}).items():
            self.graph.index_ip(ip, neighbour_mac)
            self.graph.add_edge(IdentityEdge(neighbour_mac, "arp", ip, 0.8, "endpoint"))

        sockets: set[tuple] = set()
        # Recently closed sockets count as reported: an honest sensor still
        # names a connection NETRA severed a moment ago.
        for b in report.get("recent_bindings", []) or []:
            sockets.add((b["local_ip"], b["local_port"]))
        for b in report.get("bindings", []):
            sockets.add((b["local_ip"], b["local_port"]))
            self.graph.index_socket(b["local_ip"], b["local_port"], mac)
            self.graph.add_edge(
                IdentityEdge(
                    mac,
                    "process",
                    f"{b['process']}:{b['pid']}->{b['remote_ip']}:{b['remote_port']}",
                    1.0,
                    "endpoint",
                )
            )
        self._reported_sockets[mac] = sockets
        self._divergence_check(mac, sockets)

    # ------------------------------------------------------------- wire truth

    async def _consume_flows(self) -> None:
        q = self.bus.subscribe(Topics.FLOW)
        while self.running:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            await self._correlate(msg)

    async def _correlate(self, msg: dict[str, Any]) -> None:
        flow = FlowEvent(**msg["flow"])
        # Fast path: in-memory resolution only. No SQLite on this call.
        mac, method = self.graph.resolve(flow.src_ip, flow.src_port)

        if mac:
            self.resolved += 1
            flow.mac = mac
            identity = self.graph.identity_of(mac)
            self.graph.add_edge(
                IdentityEdge(
                    mac,
                    "flow",
                    f"{flow.dst_ip}:{flow.dst_port}",
                    0.9 if method == "process_socket" else 0.7,
                    "tap",
                )
            )
        else:
            self.unattributed += 1
            identity = {}

        await self.bus.publish(
            Topics.CORRELATED,
            {
                "flow": flow.to_dict(),
                "mac": mac,
                "method": method,
                "identity": identity,
                "unattributed_reason": None if mac else method,
            },
        )

        if mac:
            self._note_wire_socket(flow, mac)
        await self._drain_tamper()

    def _note_wire_socket(self, flow: FlowEvent, mac: str) -> None:
        """Record that the wire saw this socket, so reports can be checked against it."""
        at = now()
        sockets = self._wire_sockets[mac]
        entry = sockets.setdefault(
            (flow.src_ip, flow.src_port), {"first_seen": at, "last_seen": at, "missed": 0}
        )
        entry["last_seen"] = at
        cutoff = at - WIRE_SOCKET_TTL_S
        for key, value in list(sockets.items()):
            if value["last_seen"] < cutoff:
                del sockets[key]

    def _divergence_check(self, mac: str, reported: set[tuple]) -> None:
        """Wire saw a socket the sensor never named -> the agent is concealing it.

        Checked per report rather than per flow: a connection severed in
        milliseconds stops producing wire events immediately, and the
        concealment must still surface. An honest sensor keeps naming a socket
        for a few seconds after it closes (``recent_bindings``), so only a
        sensor that is actually hiding something accumulates misses.
        """
        seen_now = now()
        for key, entry in self._wire_sockets.get(mac, {}).items():
            if key in reported:
                entry["missed"] = 0
                continue
            if seen_now - entry["last_seen"] > DIVERGENCE_ACTIVE_WINDOW_S:
                continue  # traffic has stopped; silence about it is honest
            entry["missed"] += 1
            if (
                entry["missed"] < DIVERGENCE_MISSED_REPORTS
                or (mac, key) in self._flagged_divergence
            ):
                continue
            self._flagged_divergence.add((mac, key))
            self.tamper_signals += 1
            signal = TamperSignal(
                mac=mac,
                agent_id=None,
                kind="divergence",
                detail=(
                    f"tap observed {key[0]}:{key[1]} for {mac}, but its endpoint agent "
                    f"omitted that socket from {entry['missed']} consecutive reports"
                ),
                severity=Severity.HIGH,
            )
            log.warning("tamper (divergence): %s", signal.detail)
            self._pending_tamper.append(signal)

    async def _drain_tamper(self) -> None:
        """Publish signals raised from synchronous report handling."""
        while self._pending_tamper:
            await self.bus.publish(Topics.TAMPER, self._pending_tamper.pop(0).to_dict())

    # ------------------------------------------------------------ agent health

    async def _watch_silence(self) -> None:
        while self.running:
            await asyncio.sleep(0.25)
            for mac, last in list(self._last_report.items()):
                if now() - last <= SILENCE_TIMEOUT_S or mac in self._silent:
                    continue
                self._silent.add(mac)
                self.tamper_signals += 1
                signal = TamperSignal(
                    mac=mac,
                    agent_id=None,
                    kind="silence",
                    detail=f"endpoint agent for {mac} stopped reporting "
                    f"{now() - last:.1f}s ago",
                    severity=Severity.HIGH,
                )
                log.warning("tamper (silence): %s", signal.detail)
                await self.bus.publish(Topics.TAMPER, signal.to_dict())

    def stop(self) -> None:
        self.running = False

    def stats(self) -> dict[str, Any]:
        total = self.resolved + self.unattributed
        return {
            "resolved": self.resolved,
            "unattributed": self.unattributed,
            "attribution_rate": round(self.resolved / total, 4) if total else 0.0,
            "tamper_signals": self.tamper_signals,
            "silent_agents": sorted(self._silent),
        }
