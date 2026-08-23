"""Network tap agent -- wire truth.

Reads a SPAN/mirror feed and emits 5-tuple flow metadata. It never inspects
payload and never trusts an endpoint: this feed is what the endpoint agents get
cross-validated against.

Two capture modes:
  * ``sim``  -- reads the emulated wire from :mod:`netra.sim.network` (default)
  * ``live`` -- scapy sniff on a real interface, requires scapy and privileges
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from ..core.bus import MessageBus, Topics
from ..core.models import FlowEvent, now

log = logging.getLogger("netra.tap")


class TapAgent:
    def __init__(self, bus: MessageBus, net=None, mode: str = "sim", iface: str = "") -> None:
        self.bus = bus
        self.net = net
        self.mode = mode
        self.iface = iface
        self.running = False
        self.flows_seen = 0
        self.observations = 0
        # flow_id -> first time this tap saw a packet for the flow
        self._first_seen: dict[str, float] = {}

    async def run(self) -> None:
        self.running = True
        if self.mode == "live":
            await self._run_live()
        else:
            await self._run_sim()

    async def _run_sim(self) -> None:
        if self.net is None:
            raise RuntimeError("sim capture mode requires a SimNetwork")
        while self.running:
            try:
                obs = await asyncio.wait_for(self.net.wire.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            await self._emit(obs)

    async def _emit(self, obs: dict[str, Any]) -> None:
        self.observations += 1
        flow_id = obs["flow_id"]
        if flow_id not in self._first_seen:
            self._first_seen[flow_id] = obs.get("first_packet_at") or now()
            self.flows_seen += 1

        event = FlowEvent(
            flow_id=flow_id,
            src_ip=obs["src_ip"],
            src_port=obs["src_port"],
            dst_ip=obs["dst_ip"],
            dst_port=obs["dst_port"],
            protocol=obs["protocol"],
            bytes_out=obs["bytes_out"],
            bytes_in=obs["bytes_in"],
            packets=obs["packets"],
            started_at=obs["started_at"],
            observed_at=now(),
            public_ip=obs.get("public_ip"),
            first_packet_at=self._first_seen[flow_id],
            label=obs.get("label"),
        )
        await self.bus.publish(
            Topics.FLOW,
            {
                "flow": event.to_dict(),
                # The tap knows the NAT mapping it observed, nothing more. It
                # deliberately does not know the MAC -- that is correlation's job.
                "public_port": obs.get("public_port"),
                "wire_truth": True,
            },
        )

    async def _run_live(self) -> None:
        """Live capture. Kept deliberately thin -- the sim path is the demo path."""
        try:
            from scapy.all import AsyncSniffer, IP, TCP  # noqa: F401
        except ImportError as exc:  # pragma: no cover - depends on host setup
            raise RuntimeError(
                "live capture needs scapy (pip install scapy) and Npcap/libpcap"
            ) from exc
        from scapy.all import AsyncSniffer, IP, TCP

        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def handle(pkt) -> None:  # pragma: no cover - requires a live NIC
            if IP not in pkt or TCP not in pkt:
                return
            ip, tcp = pkt[IP], pkt[TCP]
            loop.call_soon_threadsafe(
                queue.put_nowait,
                {
                    "flow_id": f"{ip.src}:{tcp.sport}->{ip.dst}:{tcp.dport}",
                    "src_ip": ip.src,
                    "src_port": int(tcp.sport),
                    "dst_ip": ip.dst,
                    "dst_port": int(tcp.dport),
                    "protocol": "tcp",
                    "bytes_out": int(len(pkt)),
                    "bytes_in": 0,
                    "packets": 1,
                    "started_at": now(),
                    "first_packet_at": now(),
                },
            )

        sniffer = AsyncSniffer(iface=self.iface or None, prn=handle, store=False)
        sniffer.start()
        log.info("live capture started on %s", self.iface or "default iface")
        try:
            while self.running:
                try:
                    obs = await asyncio.wait_for(queue.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                await self._emit(obs)
        finally:
            sniffer.stop()

    def stop(self) -> None:
        self.running = False
