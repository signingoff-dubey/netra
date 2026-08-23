"""Sensor wire contract validation.

Reports arriving from a non-Python sensor build cross a process boundary, so
they are untrusted input: a build compiled against an older contract, a partial
write, or a tampered payload all look the same at the socket. This module is
the single gate they pass through before anything downstream keys an identity
on them.

The rule is the same one the correlation agent applies to everything else: a
report that cannot be trusted is rejected with a reason, never silently
half-accepted.
"""

from __future__ import annotations

from typing import Any, Optional

from .models import WIRE_CONTRACT_VERSION

IMPLEMENTATIONS = ("python", "go", "rust")

_REPORT_FIELDS: dict[str, tuple[type, ...]] = {
    "contract_version": (str,),
    "agent_id": (str,),
    "implementation": (str,),
    "hostname": (str,),
    "mac": (str,),
    "ip": (str,),
    "reported_at": (int, float),
    "bindings": (list,),
    "arp_table": (dict,),
}

_BINDING_FIELDS: dict[str, tuple[type, ...]] = {
    "pid": (int,),
    "process": (str,),
    "local_ip": (str,),
    "local_port": (int,),
    "remote_ip": (str,),
    "remote_port": (int,),
    "protocol": (str,),
}


class ContractError(ValueError):
    """The payload is not a valid endpoint report."""


def _valid_mac(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    parts = value.split(":")
    return len(parts) == 6 and all(
        len(p) == 2 and all(c in "0123456789abcdefABCDEF" for c in p) for p in parts
    )


def violations(payload: Any) -> list[str]:
    """Every way this payload breaks the contract. Empty means it conforms."""
    if not isinstance(payload, dict):
        return [f"payload is {type(payload).__name__}, expected object"]

    found: list[str] = []
    for field, kinds in _REPORT_FIELDS.items():
        if field not in payload:
            found.append(f"missing field {field!r}")
        elif not isinstance(payload[field], kinds) or isinstance(payload[field], bool):
            found.append(
                f"field {field!r} is {type(payload[field]).__name__}, "
                f"expected {'/'.join(k.__name__ for k in kinds)}"
            )

    version = payload.get("contract_version")
    if isinstance(version, str) and version != WIRE_CONTRACT_VERSION:
        found.append(
            f"contract version {version!r} != {WIRE_CONTRACT_VERSION!r} -- rebuild the sensor"
        )
    if payload.get("implementation") not in IMPLEMENTATIONS:
        found.append(f"unknown implementation {payload.get('implementation')!r}")
    if not _valid_mac(payload.get("mac")):
        found.append(f"malformed MAC {payload.get('mac')!r} -- MAC is the primary identity key")

    for group in ("bindings", "recent_bindings"):
        entries = payload.get(group)
        if entries is None:
            continue  # recent_bindings is optional; bindings is checked above
        if not isinstance(entries, list):
            found.append(f"field {group!r} is not a list")
            continue
        for i, binding in enumerate(entries):
            if not isinstance(binding, dict):
                found.append(f"{group}[{i}] is not an object")
                continue
            for field, kinds in _BINDING_FIELDS.items():
                if field not in binding:
                    found.append(f"{group}[{i}] missing {field!r}")
                elif not isinstance(binding[field], kinds) or isinstance(binding[field], bool):
                    found.append(f"{group}[{i}].{field} is not {kinds[0].__name__}")

    arp = payload.get("arp_table")
    if isinstance(arp, dict):
        for ip, mac in arp.items():
            if not isinstance(ip, str) or not _valid_mac(mac):
                found.append(f"arp_table entry {ip!r} -> {mac!r} is not ip -> mac")

    return found


def normalize(payload: dict[str, Any]) -> dict[str, Any]:
    """Fill in the optional fields the correlation agent expects to be present.

    A build may legitimately omit `recent_bindings`, `dhcp_lease`, or `user`.
    Downstream code should not have to care which build it is reading.
    """
    report = dict(payload)
    report.setdefault("recent_bindings", [])
    report.setdefault("dhcp_lease", None)
    report.setdefault("user", None)
    report["mac"] = report["mac"].lower()
    return report


def parse_report(payload: Any) -> dict[str, Any]:
    """Validate and normalize, or raise :class:`ContractError` with every reason."""
    found = violations(payload)
    if found:
        raise ContractError("; ".join(found))
    return normalize(payload)


def describe(payload: Any) -> Optional[str]:
    """One-line summary of a report, for logs. None when it does not conform."""
    if violations(payload):
        return None
    return (
        f"{payload['implementation']} sensor {payload['agent_id']} "
        f"on {payload['hostname']} ({payload['mac']}): "
        f"{len(payload['bindings'])} bindings"
    )
