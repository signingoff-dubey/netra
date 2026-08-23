"""The HTTP ingest that out-of-process sensor builds report through."""

from __future__ import annotations

import pytest

from netra.core.bus import Topics
from netra.core.models import WIRE_CONTRACT_VERSION
from netra.dashboard.server import build_app
from netra.mesh import Mesh

from .test_contract import report

fastapi_testclient = pytest.importorskip("fastapi.testclient")


@pytest.fixture
def mesh_and_client():
    mesh = Mesh(hosts=2, db_path=":memory:")
    seen: list[tuple[str, dict]] = []
    mesh.bus.tap(lambda topic, message: seen.append((topic, message)))
    with fastapi_testclient.TestClient(build_app(mesh)) as client:
        yield mesh, client, seen
    mesh.graph.close()


def published(seen) -> list[dict]:
    return [msg for topic, msg in seen if topic == Topics.ENDPOINT_REPORT]


def test_a_conforming_report_reaches_the_bus(mesh_and_client):
    _, client, seen = mesh_and_client
    response = client.post("/api/sensor/report", json=report())

    assert response.status_code == 200
    assert response.json() == {"accepted": True, "mac": "aa:bb:cc:00:00:01"}
    assert len(published(seen)) == 1
    assert published(seen)[0]["implementation"] == "go"


@pytest.mark.parametrize("impl", ["go", "rust"])
def test_both_native_builds_are_accepted(mesh_and_client, impl):
    _, client, seen = mesh_and_client
    assert client.post("/api/sensor/report", json=report(implementation=impl)).status_code == 200
    assert published(seen)[0]["implementation"] == impl


def test_a_stale_build_is_rejected_with_a_reason(mesh_and_client):
    _, client, seen = mesh_and_client
    response = client.post("/api/sensor/report", json=report(contract_version="1.0.0"))

    assert response.status_code == 422
    assert "contract version" in response.json()["error"]
    assert published(seen) == [], "a rejected report must never reach the bus"


def test_a_report_without_a_mac_is_rejected(mesh_and_client):
    _, client, seen = mesh_and_client
    response = client.post("/api/sensor/report", json=report(mac="nope"))
    assert response.status_code == 422
    assert published(seen) == []


def test_a_non_json_body_is_rejected(mesh_and_client):
    _, client, _ = mesh_and_client
    response = client.post(
        "/api/sensor/report",
        content=b"not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 400


def test_optional_fields_are_filled_before_publication(mesh_and_client):
    _, client, seen = mesh_and_client
    payload = report()
    for field in ("recent_bindings", "dhcp_lease", "user"):
        payload.pop(field)

    client.post("/api/sensor/report", json=payload)
    delivered = published(seen)[0]
    assert delivered["recent_bindings"] == []
    assert delivered["dhcp_lease"] is None
    assert delivered["user"] is None


def test_an_ingested_report_populates_the_identity_graph(mesh_and_client):
    mesh, client, _ = mesh_and_client
    client.post("/api/sensor/report", json=report())
    # The correlation agent consumes from the bus; feeding it directly proves
    # the ingested shape is the shape it already knows how to read.
    mesh.correlation._ingest_report(report())

    assert mesh.graph.resolve("10.0.4.10", 40001) == ("aa:bb:cc:00:00:01", "process_socket")
    assert mesh.graph.identity_of("aa:bb:cc:00:00:01")["hostname"] == "finance-01"


def test_the_contract_version_is_the_one_the_sensors_are_built_against():
    """A bump here without rebuilding the native sensors breaks ingest loudly."""
    go_source = (
        pytest.importorskip("pathlib").Path(__file__).resolve().parent.parent
        / "sensors" / "go" / "report.go"
    ).read_text(encoding="utf-8")
    rust_source = (
        pytest.importorskip("pathlib").Path(__file__).resolve().parent.parent
        / "sensors" / "rust" / "src" / "report.rs"
    ).read_text(encoding="utf-8")

    assert f'ContractVersion = "{WIRE_CONTRACT_VERSION}"' in go_source
    assert f'CONTRACT_VERSION: &str = "{WIRE_CONTRACT_VERSION}"' in rust_source
