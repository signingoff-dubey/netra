"""Wire contract validation for reports arriving from out-of-process sensors."""

from __future__ import annotations

import pytest

from netra.core.contract import ContractError, describe, normalize, parse_report, violations
from netra.core.models import WIRE_CONTRACT_VERSION


def report(**overrides):
    payload = {
        "contract_version": WIRE_CONTRACT_VERSION,
        "agent_id": "agent-abc123def456",
        "implementation": "go",
        "hostname": "finance-01",
        "mac": "aa:bb:cc:00:00:01",
        "ip": "10.0.4.10",
        "reported_at": 1_700_000_000.25,
        "bindings": [{
            "pid": 4242, "process": "cmd.exe", "local_ip": "10.0.4.10", "local_port": 40001,
            "remote_ip": "45.83.220.19", "remote_port": 8443, "protocol": "tcp",
        }],
        "recent_bindings": [],
        "arp_table": {"10.0.4.11": "aa:bb:cc:00:00:02"},
        "dhcp_lease": None,
        "user": "user01",
    }
    payload.update(overrides)
    return payload


def test_a_conforming_report_passes():
    assert violations(report()) == []
    assert parse_report(report())["mac"] == "aa:bb:cc:00:00:01"


@pytest.mark.parametrize("impl", ["python", "go", "rust"])
def test_every_sensor_build_is_accepted(impl):
    assert violations(report(implementation=impl)) == []


def test_a_stale_build_is_rejected_by_version():
    found = violations(report(contract_version="1.0.0"))
    assert any("contract version" in v for v in found)


def test_an_unknown_build_is_rejected():
    assert any("unknown implementation" in v for v in violations(report(implementation="cobol")))


@pytest.mark.parametrize("mac", ["not-a-mac", "aa:bb:cc:00:00", "zz:bb:cc:00:00:01", 42, None])
def test_a_malformed_mac_is_rejected(mac):
    assert any("MAC" in v for v in violations(report(mac=mac)))


def test_missing_fields_are_each_reported():
    payload = report()
    del payload["hostname"]
    del payload["ip"]
    found = violations(payload)
    assert any("'hostname'" in v for v in found)
    assert any("'ip'" in v for v in found)


def test_a_timestamp_must_be_numeric():
    assert any("reported_at" in v for v in violations(report(reported_at="just now")))


def test_booleans_are_not_accepted_as_numbers():
    assert any("reported_at" in v for v in violations(report(reported_at=True)))


def test_a_malformed_binding_is_reported_with_its_index():
    payload = report(bindings=[{"pid": 1}])
    found = violations(payload)
    assert any("bindings[0] missing 'process'" in v for v in found)


def test_binding_field_types_are_checked():
    binding = report()["bindings"][0] | {"local_port": "40001"}
    assert any("local_port" in v for v in violations(report(bindings=[binding])))


def test_recent_bindings_are_validated_when_present():
    assert any("recent_bindings[0]" in v for v in violations(report(recent_bindings=[{"pid": 1}])))


def test_a_junk_arp_entry_is_rejected():
    assert any("arp_table" in v for v in violations(report(arp_table={"10.0.4.11": "nope"})))


def test_a_non_object_payload_is_rejected():
    assert violations("just a string")
    assert violations([1, 2, 3])


def test_optional_fields_are_filled_in_for_downstream():
    payload = report()
    for field in ("recent_bindings", "dhcp_lease", "user"):
        payload.pop(field)
    normalized = normalize(payload)
    assert normalized["recent_bindings"] == []
    assert normalized["dhcp_lease"] is None
    assert normalized["user"] is None


def test_mac_is_lowercased_so_identities_do_not_split():
    assert normalize(report(mac="AA:BB:CC:00:00:01"))["mac"] == "aa:bb:cc:00:00:01"


def test_parse_report_raises_with_every_reason():
    with pytest.raises(ContractError) as exc:
        parse_report(report(mac="nope", implementation="cobol"))
    assert "MAC" in str(exc.value)
    assert "implementation" in str(exc.value)


def test_describe_summarises_a_valid_report():
    summary = describe(report())
    assert "go sensor" in summary
    assert "finance-01" in summary
    assert "1 bindings" in summary


def test_describe_returns_none_for_an_invalid_report():
    assert describe(report(mac="nope")) is None
