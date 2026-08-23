"""Mesh assembly -- wires every agent together and owns their lifecycle.

One object so the CLI, the dashboard, and the tests all drive an identical mesh.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Optional

from .agents.anomaly import AnomalyAgent
from .agents.correlation import CorrelationAgent
from .agents.endpoint import EndpointAgent
from .agents.orchestrator import OrchestratorAgent
from .agents.response import ResponseAgent
from .agents.tap import TapAgent
from .ai.orchestrator import AIOrchestrator
from .config import CONFIG, Config
from .core.bus import Topics, build_bus
from .sim import attacks as attack_lib
from .sim.network import SimNetwork
from .sim.traffic import BenignTrafficGenerator
from .storage.graph import IdentityGraph

log = logging.getLogger("netra.mesh")


class Mesh:
    def __init__(self, cfg: Optional[Config] = None, hosts: int = 8, db_path: Optional[str] = None) -> None:
        self.cfg = cfg or CONFIG
        self.bus = build_bus(self.cfg.bus, self.cfg.redis_url)
        self.graph = IdentityGraph(db_path or self.cfg.db_path)
        self.net = SimNetwork(host_count=hosts, seed=self.cfg.seed)
        self.benign = BenignTrafficGenerator(self.net, seed=self.cfg.seed)

        self.tap = TapAgent(self.bus, net=self.net, mode=self.cfg.capture_mode, iface=self.cfg.tap_iface)
        self.endpoints = [
            EndpointAgent(self.bus, sim_host=host, net=self.net, implementation=host.sensor_impl)
            for host in self.net.host_list()
        ]
        self.correlation = CorrelationAgent(self.bus, self.graph)
        # The simulated day is a working afternoon, so 'off hours' means something
        # in the demo instead of being true for every flow after 20:00 local.
        self.anomaly = AnomalyAgent(self.bus, hour_of_day=14)
        self.ai = AIOrchestrator(self.cfg.ai, graph=self.graph)
        self.response = ResponseAgent(self.cfg.response, net=self.net, graph=self.graph)
        self.orchestrator = OrchestratorAgent(
            self.bus,
            self.graph,
            self.ai,
            self.response,
            cfg=self.cfg.response,
            shared_hosts=hosts,
        )

        self._tasks: list[asyncio.Task] = []
        self.started = False
        self.baseline_done = False
        self.events: list[dict[str, Any]] = []
        self.bus.tap(self._record_event)

    def _record_event(self, topic: str, message: dict) -> None:
        if topic in (Topics.INCIDENT_UPDATE, Topics.TAMPER):
            self.events.append({"topic": topic, **message})
            if len(self.events) > 500:
                del self.events[:100]

    # ------------------------------------------------------------------ start

    async def start(self) -> None:
        if self.started:
            return
        await self.ai.probe()
        runners = [
            self.net.run(),
            self.tap.run(),
            self.correlation.run(),
            self.anomaly.run(),
            self.orchestrator.run(),
            *(agent.run() for agent in self.endpoints),
        ]
        self._tasks = [asyncio.create_task(r) for r in runners]
        self.started = True
        log.info(
            "mesh started: %d hosts, %d sensors (python/go/rust mix), capture=%s, tiers=%s",
            len(self.net.hosts),
            len(self.endpoints),
            self.cfg.capture_mode,
            {k: v for k, v in self.ai.availability.items() if k != "heuristic"},
        )

    async def warm_baseline(self, seconds: float = 12.0) -> dict[str, Any]:
        """Run benign traffic so every identity has a baseline before any attack.

        Detection against an unbuilt baseline is meaningless, so this is a
        prerequisite and not an optimisation.
        """
        if not self.started:
            await self.start()
        self.anomaly.learning = True
        task = asyncio.create_task(self.benign.run())
        await asyncio.sleep(seconds)
        self.benign.stop()
        task.cancel()
        # Let the tail of the traffic drain through the pipeline.
        await asyncio.sleep(0.6)
        self.anomaly.learning = False
        fitted = self.anomaly.fit_forest()
        self.baseline_done = True
        stats = {
            "flows_started": self.benign.started,
            "scored": self.anomaly.scored,
            "baselined_identities": self.anomaly.stats()["baselined_identities"],
            "forest_fitted": fitted,
            "attribution": self.correlation.stats(),
        }
        log.info("baseline complete: %s", stats)
        return stats

    async def keep_benign_running(self) -> asyncio.Task:
        """Background benign traffic, so the attack has something to hide in."""
        task = asyncio.create_task(self.benign.run())
        self._tasks.append(task)
        return task

    # ----------------------------------------------------------------- attack

    async def fire(self, name: str, host_name: Optional[str] = None) -> dict[str, Any]:
        attack = attack_lib.get(name)
        host = self.net.host_by_name(host_name) if host_name else None
        if host is None:
            host = self.net.host_list()[2]
        log.info("firing %s from %s (%s)", name, host.hostname, host.mac)

        result = await attack.run(self.net, host)
        if result.get("force_hour") is not None:
            self.anomaly._hour_override = result["force_hour"]
        result.update(
            {
                "attack": name,
                "description": attack.description,
                "host": host.hostname,
                "mac": host.mac,
                "expect": attack.expect.__dict__,
            }
        )
        return result

    def incidents_for_flows(self, flow_ids: list[str]) -> list:
        out = []
        for flow_id in flow_ids:
            incident_id = self.orchestrator.by_flow.get(flow_id)
            if incident_id:
                out.append(self.orchestrator.incidents[incident_id])
        return out

    # ------------------------------------------------------------------- stop

    async def stop(self) -> None:
        self.benign.stop()
        self.net.stop()
        for agent in (self.tap, self.correlation, self.anomaly, self.orchestrator, *self.endpoints):
            agent.stop()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self.started = False

    def stats(self) -> dict[str, Any]:
        return {
            "network": self.net.stats(),
            "tap": {"flows_seen": self.tap.flows_seen, "observations": self.tap.observations},
            "correlation": self.correlation.stats(),
            "anomaly": self.anomaly.stats(),
            "orchestrator": self.orchestrator.stats(),
            "response": self.response.stats(),
            "ai": self.ai.stats(),
            "storage": self.graph.stats(),
            "sensors": {
                impl: sum(1 for a in self.endpoints if a.implementation == impl)
                for impl in ("python", "go", "rust")
            },
        }
