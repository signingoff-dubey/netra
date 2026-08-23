"""Response agent -- active containment.

Kill paths, in the order they fire:

1. **TCP RST injection** -- severs the connection immediately
2. **Firewall rule push** -- durable block so it cannot simply reconnect
3. **Switch-port quarantine** -- stretch (PRD FR16), mock SNMP target only

Nothing fires without a threshold check upstream. Every action is written to the
audit log with the deciding tier and the evidence behind it, and every action is
reversible: an LLM tier that later overturns the verdict triggers a rollback.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import subprocess
from typing import Any, Optional

from ..config import ResponseConfig
from ..core.models import ResponseAction, now
from ..storage.graph import IdentityGraph

log = logging.getLogger("netra.response")


class ResponseAgent:
    def __init__(
        self,
        cfg: Optional[ResponseConfig] = None,
        net=None,
        graph: Optional[IdentityGraph] = None,
    ) -> None:
        self.cfg = cfg or ResponseConfig()
        self.net = net
        self.graph = graph
        self.actions: list[dict[str, Any]] = []
        self.firewall_rules: list[dict[str, Any]] = []
        self.quarantined: set[str] = set()

    # ----------------------------------------------------------------- public

    def sever(self, incident, reason: str) -> dict[str, Any]:
        """Kill the flow. This call is on the 1s critical path -- keep it cheap."""
        flow = incident.flow
        started = now()
        rst_ok = self._tcp_rst(flow)
        fw_ok = self._firewall_block(flow, incident.mac)

        action = {
            "action": ResponseAction.TCP_RST.value if rst_ok else ResponseAction.FIREWALL_BLOCK.value,
            "tcp_rst": rst_ok,
            "firewall": fw_ok,
            "mac": incident.mac,
            "flow_id": flow.flow_id,
            "target": f"{flow.dst_ip}:{flow.dst_port}",
            "reason": reason,
            "mode": self.cfg.mode,
            "at": started,
            "took_ms": round((now() - started) * 1000, 2),
            "rolled_back": False,
        }
        self.actions.append(action)
        incident.actions.append(action)
        self._audit(incident, f"severed flow {flow.flow_id} ({reason})")
        return action

    def quarantine(self, incident, reason: str) -> dict[str, Any]:
        """Stretch goal: switch-port quarantine via SNMP. Mock target only."""
        mac = incident.mac
        ok = False
        if mac:
            self.quarantined.add(mac)
            if self.net is not None:
                self.net.quarantine(mac)
                self.net.sever_by_mac(mac, reason)
                ok = True
        action = {
            "action": ResponseAction.SWITCH_QUARANTINE.value,
            "mac": mac,
            "ok": ok,
            "reason": reason,
            "mode": "mock_snmp",
            "at": now(),
            "rolled_back": False,
        }
        self.actions.append(action)
        incident.actions.append(action)
        self._audit(incident, f"quarantined {mac} ({reason})")
        return action

    def rollback(self, incident, reason: str) -> dict[str, Any]:
        """Undo containment after a tier overturns the fast path's call."""
        mac = incident.mac
        self.firewall_rules = [
            r for r in self.firewall_rules if r.get("flow_id") != incident.flow.flow_id
        ]
        if mac in self.quarantined:
            self.quarantined.discard(mac)
            if self.net is not None:
                self.net.blocked_macs.discard(mac)
        for a in incident.actions:
            a["rolled_back"] = True
        action = {
            "action": "rollback",
            "mac": mac,
            "flow_id": incident.flow.flow_id,
            "reason": reason,
            "at": now(),
        }
        self.actions.append(action)
        incident.actions.append(action)
        self._audit(incident, f"rolled back containment ({reason})")
        return action

    # ---------------------------------------------------------------- kill ops

    def _tcp_rst(self, flow) -> bool:
        if self.cfg.mode == "simulated":
            if self.net is None:
                return False
            return self.net.sever(flow.flow_id, "tcp_rst")
        return self._tcp_rst_live(flow)

    def _tcp_rst_live(self, flow) -> bool:  # pragma: no cover - needs raw sockets
        try:
            from scapy.all import IP, TCP, send

            pkt = IP(src=flow.src_ip, dst=flow.dst_ip) / TCP(
                sport=flow.src_port, dport=flow.dst_port, flags="R", seq=1
            )
            send(pkt, verbose=False)
            return True
        except Exception:
            log.exception("live RST injection failed")
            return False

    def _firewall_block(self, flow, mac: Optional[str]) -> bool:
        rule = {
            "flow_id": flow.flow_id,
            "mac": mac,
            "src": f"{flow.src_ip}:{flow.src_port}",
            "dst": f"{flow.dst_ip}:{flow.dst_port}",
            "proto": flow.protocol,
            "at": now(),
        }
        self.firewall_rules.append(rule)
        if self.cfg.mode == "simulated":
            return True
        return self._firewall_block_live(flow)

    def _firewall_block_live(self, flow) -> bool:  # pragma: no cover - needs root
        binary = shutil.which("nft") or shutil.which("iptables")
        if not binary:
            log.warning("no nftables/iptables binary available; rule not pushed")
            return False
        if binary.endswith("iptables"):
            cmd = [
                binary, "-I", "FORWARD", "1",
                "-s", flow.src_ip, "-d", flow.dst_ip,
                "-p", flow.protocol, "--dport", str(flow.dst_port),
                "-j", "DROP",
            ]
        else:
            cmd = [
                binary, "add", "rule", "inet", "netra", "forward",
                "ip", "saddr", flow.src_ip, "ip", "daddr", flow.dst_ip,
                flow.protocol, "dport", str(flow.dst_port), "drop",
            ]
        try:
            subprocess.run(cmd, check=True, capture_output=True, timeout=2)
            return True
        except Exception:
            log.exception("firewall rule push failed")
            return False

    # ------------------------------------------------------------------ audit

    def _audit(self, incident, detail: str) -> None:
        if self.graph is not None:
            tier = incident.final_verdict.tier if incident.final_verdict else "fast_path"
            self.graph.audit(incident.incident_id, "action", detail, tier=tier)

    def stats(self) -> dict[str, Any]:
        return {
            "actions": len(self.actions),
            "firewall_rules": len(self.firewall_rules),
            "quarantined": sorted(self.quarantined),
            "mode": self.cfg.mode,
        }
