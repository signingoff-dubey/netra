"""Live attribution dashboard -- FastAPI + WebSocket.

Shows the chain a perimeter tool cannot: shared public IP -> NAT hop -> internal
MAC -> device identity -> flagged behaviour, with the per-stage latency
breakdown that demonstrates the sub-second kill rather than asserting it.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse

from ..core.bus import Topics
from ..core.contract import ContractError, parse_report
from ..mesh import Mesh
from ..sim import attacks as attack_lib

log = logging.getLogger("netra.dashboard")

STATIC = Path(__file__).parent / "static"


def build_app(mesh: Mesh) -> FastAPI:
    app = FastAPI(title="NETRA", docs_url="/api/docs")
    clients: set[WebSocket] = set()

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return (STATIC / "index.html").read_text(encoding="utf-8")

    @app.get("/api/stats")
    async def stats() -> JSONResponse:
        return JSONResponse(mesh.stats())

    @app.get("/api/identities")
    async def identities() -> JSONResponse:
        out = []
        for row in mesh.graph.all_identities():
            mac = row["mac"]
            out.append(
                {
                    **row,
                    "edges": mesh.graph.edges_of(mac)[:12],
                    "quarantined": mac in mesh.response.quarantined,
                    "sensor": next(
                        (a.implementation for a in mesh.endpoints if a.sim_host.mac == mac),
                        "unknown",
                    ),
                }
            )
        return JSONResponse({"public_ip": mesh.net.public_ip, "identities": out})

    @app.get("/api/incidents")
    async def incidents(limit: int = 50) -> JSONResponse:
        items = sorted(
            (i.to_dict() for i in mesh.orchestrator.incidents.values()),
            key=lambda d: d["created_at"],
            reverse=True,
        )
        return JSONResponse({"incidents": items[:limit]})

    @app.get("/api/incidents/{incident_id}")
    async def incident(incident_id: str) -> JSONResponse:
        found = mesh.orchestrator.incidents.get(incident_id)
        if not found:
            return JSONResponse({"error": "not found"}, status_code=404)
        return JSONResponse(
            {"incident": found.to_dict(), "audit": mesh.graph.audit_trail(incident_id)}
        )

    @app.get("/api/attacks")
    async def attacks() -> JSONResponse:
        return JSONResponse(
            {
                "attacks": [
                    {
                        "name": a.name,
                        "description": a.description,
                        "expect": a.expect.__dict__,
                    }
                    for a in attack_lib.ATTACKS.values()
                ]
            }
        )

    @app.post("/api/attacks/{name}")
    async def fire(name: str, host: Optional[str] = None) -> JSONResponse:
        try:
            result = await mesh.fire(name, host_name=host)
        except KeyError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        return JSONResponse(result)

    @app.post("/api/sensor/report")
    async def sensor_report(request: Request) -> JSONResponse:
        """Ingest for out-of-process sensor builds (Go, Rust).

        The in-process Python sensors publish straight onto the bus. A native
        build has to cross a socket to get here, so its payload is validated
        against the wire contract before anything downstream keys an identity
        on it -- a stale build is rejected loudly rather than silently
        producing half-attributed flows.
        """
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"error": "body is not valid JSON"}, status_code=400)

        try:
            report = parse_report(payload)
        except ContractError as exc:
            log.warning("rejected sensor report: %s", exc)
            return JSONResponse({"error": str(exc)}, status_code=422)

        await mesh.bus.publish(Topics.ENDPOINT_REPORT, report)
        return JSONResponse({"accepted": True, "mac": report["mac"]})

    @app.post("/api/incidents/{incident_id}/approve")
    async def approve(incident_id: str) -> JSONResponse:
        action = mesh.orchestrator.approve(incident_id)
        if action is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        return JSONResponse(action)

    @app.post("/api/incidents/{incident_id}/dismiss")
    async def dismiss(incident_id: str) -> JSONResponse:
        return JSONResponse({"ok": mesh.orchestrator.dismiss(incident_id)})

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        clients.add(socket)
        queue = mesh.bus.subscribe(Topics.INCIDENT_UPDATE)
        try:
            await socket.send_text(json.dumps({"type": "hello", "stats": mesh.stats()}))
            while True:
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=2.0)
                    await socket.send_text(json.dumps(message, default=str))
                except asyncio.TimeoutError:
                    await socket.send_text(json.dumps({"type": "stats", "stats": mesh.stats()}))
        except WebSocketDisconnect:
            pass
        except Exception:
            log.debug("websocket closed", exc_info=True)
        finally:
            clients.discard(socket)
            mesh.bus.unsubscribe(Topics.INCIDENT_UPDATE, queue)

    return app


async def serve(host: str = "127.0.0.1", port: int = 8000, hosts: int = 8,
                db_path: Optional[str] = None, baseline_seconds: float = 10.0) -> None:
    import uvicorn

    mesh = Mesh(hosts=hosts, db_path=db_path)
    await mesh.start()
    log.info("building baseline (%.0fs of synthetic benign traffic)...", baseline_seconds)
    await mesh.warm_baseline(seconds=baseline_seconds)
    await mesh.keep_benign_running()

    app = build_app(mesh)
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    print(f"\n  NETRA dashboard -> http://{host}:{port}\n")
    try:
        await server.serve()
    finally:
        await mesh.stop()
