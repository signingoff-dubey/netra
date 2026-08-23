"""Sensor conformance suite (PRD FR2).

One wire contract, three builds. The Python build is the reference; the Go and
Rust builds are held to the same assertions the moment they exist. Divergence
between builds is a bug, never a variant.

A non-Python build conforms by emitting one report as JSON on stdout when run
with ``--once``. Point `NETRA_SENSOR_<IMPL>` at the binary (or drop it at
``sensors/<impl>/netra-sensor``) and its reports are validated here too;
without it, that build is skipped rather than silently assumed correct.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from netra.agents.endpoint import EndpointAgent
from netra.core.bus import MessageBus
from netra.core.models import WIRE_CONTRACT_VERSION
from netra.sim.network import SimNetwork

ROOT = Path(__file__).resolve().parent.parent
IMPLEMENTATIONS = ("python", "go", "rust")

REQUIRED_FIELDS = {
    "contract_version": str,
    "agent_id": str,
    "implementation": str,
    "hostname": str,
    "mac": str,
    "ip": str,
    "reported_at": float,
    "bindings": list,
    "recent_bindings": list,
    "arp_table": dict,
}

REQUIRED_BINDING_FIELDS = {
    "pid": int,
    "process": str,
    "local_ip": str,
    "local_port": int,
    "remote_ip": str,
    "remote_port": int,
    "protocol": str,
}


# --------------------------------------------------------------- the contract

def violations(report: dict[str, Any]) -> list[str]:
    """Return every way this payload breaks the sensor wire contract."""
    out: list[str] = []

    for field, kind in REQUIRED_FIELDS.items():
        if field not in report:
            out.append(f"missing field {field!r}")
        elif not isinstance(report[field], kind):
            out.append(f"field {field!r} is {type(report[field]).__name__}, expected {kind.__name__}")

    if report.get("contract_version") != WIRE_CONTRACT_VERSION:
        out.append(
            f"contract version {report.get('contract_version')!r} "
            f"!= {WIRE_CONTRACT_VERSION!r}"
        )
    if report.get("implementation") not in IMPLEMENTATIONS:
        out.append(f"unknown implementation {report.get('implementation')!r}")

    mac = report.get("mac", "")
    if not isinstance(mac, str) or len(mac.split(":")) != 6:
        out.append(f"malformed MAC {mac!r} -- MAC is the primary identity key")

    for group in ("bindings", "recent_bindings"):
        for i, binding in enumerate(report.get(group) or []):
            if not isinstance(binding, dict):
                out.append(f"{group}[{i}] is not an object")
                continue
            for field, kind in REQUIRED_BINDING_FIELDS.items():
                if field not in binding:
                    out.append(f"{group}[{i}] missing {field!r}")
                elif not isinstance(binding[field], kind):
                    out.append(f"{group}[{i}].{field} is not {kind.__name__}")

    for ip, arp_mac in (report.get("arp_table") or {}).items():
        if not isinstance(ip, str) or not isinstance(arp_mac, str):
            out.append(f"arp_table entry {ip!r} -> {arp_mac!r} is not str -> str")

    return out


def assert_conforms(report: dict[str, Any]) -> None:
    found = violations(report)
    assert not found, "sensor contract violations:\n  " + "\n  ".join(found)


# ------------------------------------------------------------ report sources

def python_report(host_index: int = 0, net: SimNetwork | None = None) -> dict[str, Any]:
    net = net or SimNetwork(host_count=4, seed=7)
    host = net.host_list()[host_index]
    net.start_flow(host, "203.0.113.20", 443, bytes_per_tick=20_000, ticks=5)
    agent = EndpointAgent(MessageBus(), sim_host=host, net=net,
                          mode="sim", implementation="python")
    report = agent.collect()
    assert report is not None
    return report.to_dict()


def external_report(impl: str) -> dict[str, Any] | None:
    """Run a non-Python sensor build if one is present, else return None."""
    candidates = [
        os.environ.get(f"NETRA_SENSOR_{impl.upper()}"),
        str(ROOT / "sensors" / impl / "netra-sensor"),
        str(ROOT / "sensors" / impl / "netra-sensor.exe"),
    ]
    binary = next((c for c in candidates if c and (shutil.which(c) or Path(c).exists())), None)
    if binary is None:
        return None
    proc = subprocess.run([binary, "--once"], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"{impl} sensor exited {proc.returncode}: {proc.stderr[:400]}"
    return json.loads(proc.stdout)


# --------------------------------------------------------------------- tests

def test_python_reference_build_conforms():
    assert_conforms(python_report())


@pytest.mark.parametrize("impl", [i for i in IMPLEMENTATIONS if i != "python"])
def test_other_builds_conform_when_present(impl):
    report = external_report(impl)
    if report is None:
        pytest.skip(f"{impl} sensor build not present -- set NETRA_SENSOR_{impl.upper()}")
    assert_conforms(report)
    assert report["implementation"] == impl


def test_builds_agree_field_for_field_when_present():
    reference = python_report()
    others = {impl: external_report(impl) for impl in IMPLEMENTATIONS if impl != "python"}
    present = {impl: r for impl, r in others.items() if r is not None}
    if not present:
        pytest.skip("no non-Python sensor build present")
    for impl, report in present.items():
        assert set(report) == set(reference), f"{impl} build field set diverges from the reference"


def test_report_carries_the_identity_key_and_its_context():
    net = SimNetwork(host_count=4, seed=7)
    host = net.host_list()[0]
    report = python_report(net=net)
    assert report["mac"] == host.mac
    assert report["ip"] == host.ip
    assert report["hostname"] == host.hostname
    assert report["user"] == host.user
    assert report["dhcp_lease"]["mac"] == host.mac


def test_active_socket_is_bound_to_its_process():
    net = SimNetwork(host_count=4, seed=7)
    host = net.host_list()[0]
    flow = net.start_flow(host, "45.83.220.19", 8443, bytes_per_tick=500_000,
                          ticks=10, process="cmd.exe")
    agent = EndpointAgent(MessageBus(), sim_host=host, net=net, mode="sim")
    report = agent.collect().to_dict()

    match = [b for b in report["bindings"] if b["local_port"] == flow.src_port]
    assert len(match) == 1
    assert match[0]["process"] == "cmd.exe"
    assert match[0]["remote_ip"] == "45.83.220.19"
    assert match[0]["remote_port"] == 8443


def test_a_severed_socket_moves_to_recent_bindings_not_out_of_existence():
    """Without this, a connection killed in milliseconds looks like concealment."""
    net = SimNetwork(host_count=4, seed=7)
    host = net.host_list()[0]
    flow = net.start_flow(host, "45.83.220.19", 8443, bytes_per_tick=500_000, ticks=10)
    agent = EndpointAgent(MessageBus(), sim_host=host, net=net, mode="sim")
    net.sever(flow.flow_id, "tcp_rst")

    report = agent.collect().to_dict()
    assert all(b["local_port"] != flow.src_port for b in report["bindings"])
    assert any(b["local_port"] == flow.src_port for b in report["recent_bindings"])
    assert_conforms(report)


def test_a_sensor_only_reports_its_own_host():
    net = SimNetwork(host_count=4, seed=7)
    first, second = net.host_list()[0], net.host_list()[1]
    net.start_flow(second, "203.0.113.30", 443, bytes_per_tick=10_000, ticks=5)
    agent = EndpointAgent(MessageBus(), sim_host=first, net=net, mode="sim")
    report = agent.collect().to_dict()
    assert all(b["local_ip"] == first.ip for b in report["bindings"])


def test_a_tampered_sensor_omits_the_malicious_socket_but_still_conforms():
    """The report stays contract-valid; the divergence from wire truth is the tell."""
    net = SimNetwork(host_count=4, seed=7)
    host = net.host_list()[0]
    host.agent_hides_flows = True
    net.start_flow(host, "203.0.113.20", 443, bytes_per_tick=10_000, ticks=5)
    hidden = net.start_flow(host, "45.83.220.19", 8443, bytes_per_tick=900_000,
                            ticks=10, label="exfil")
    agent = EndpointAgent(MessageBus(), sim_host=host, net=net, mode="sim")

    report = agent.collect().to_dict()
    assert_conforms(report)
    ports = {b["local_port"] for b in report["bindings"] + report["recent_bindings"]}
    assert hidden.src_port not in ports


def test_a_killed_sensor_produces_silence_not_a_fabricated_report():
    net = SimNetwork(host_count=4, seed=7)
    host = net.host_list()[0]
    host.agent_online = False
    agent = EndpointAgent(MessageBus(), sim_host=host, net=net, mode="sim")
    assert agent.collect() is None


def test_sim_mode_refuses_to_run_without_a_host():
    agent = EndpointAgent(MessageBus(), sim_host=None, net=None, mode="sim")
    with pytest.raises(RuntimeError):
        agent.collect()


def test_the_validator_actually_rejects_broken_payloads():
    report = python_report()
    assert violations({**report, "contract_version": "0.9.0"})
    assert violations({**report, "mac": "not-a-mac"})
    assert violations({**report, "implementation": "cobol"})
    assert violations({k: v for k, v in report.items() if k != "bindings"})
    assert violations({**report, "bindings": [{"pid": 1}]})
