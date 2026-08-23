"""Synthetic benign traffic generator (PRD FR18).

Deterministically seeded so the anomaly baseline is reproducible run to run --
if the baseline moves between runs, a detection result means nothing.
"""

from __future__ import annotations

import asyncio
import random
from typing import Optional

from .network import SimNetwork

# Destinations a normal workstation talks to all day.
BENIGN_DESTINATIONS = [
    ("142.250.190.78", 443, "chrome.exe"),
    ("52.96.104.34", 443, "outlook.exe"),
    ("13.107.42.14", 443, "teams.exe"),
    ("140.82.113.4", 443, "git.exe"),
    ("104.16.132.229", 443, "chrome.exe"),
    ("10.0.9.20", 445, "explorer.exe"),
    ("10.0.9.31", 3306, "python.exe"),
    ("34.117.59.81", 443, "slack.exe"),
]


class BenignTrafficGenerator:
    """Starts short, small flows to a stable set of destinations."""

    def __init__(self, net: SimNetwork, seed: int = 1337, rate: float = 0.35) -> None:
        self.net = net
        self.rng = random.Random(seed + 1)
        self.rate = rate  # probability per host per tick of starting a flow
        self.running = False
        self.started = 0

    async def run(self, ticks: Optional[int] = None) -> None:
        self.running = True
        elapsed = 0
        while self.running and (ticks is None or elapsed < ticks):
            for host in self.net.host_list():
                if host.mac in self.net.blocked_macs:
                    continue
                if self.rng.random() > self.rate:
                    continue
                dst_ip, dst_port, process = self.rng.choice(BENIGN_DESTINATIONS)
                self.net.start_flow(
                    host=host,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    # Small: a few KB per 50ms tick, a handful of ticks.
                    bytes_per_tick=self.rng.randint(800, 6_000),
                    ticks=self.rng.randint(2, 8),
                    label="benign",
                    process=process,
                )
                self.started += 1
            elapsed += 1
            await asyncio.sleep(self.net.TICK)

    def stop(self) -> None:
        self.running = False
