"""Identity graph and event store.

SQLite is the durable record. It is never on the fast path: active-flow -> MAC
resolution is served from an in-memory index that the correlation agent keeps
warm, because the 1s interception floor (PRD FR21/SC2a) cannot absorb a disk
round trip.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from typing import Any, Optional

from ..core.models import now

SCHEMA = """
CREATE TABLE IF NOT EXISTS identity (
    mac         TEXT PRIMARY KEY,
    hostname    TEXT,
    ip          TEXT,
    user        TEXT,
    switch_port TEXT,
    first_seen  REAL,
    last_seen   REAL
);
CREATE TABLE IF NOT EXISTS edge (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mac         TEXT NOT NULL,
    kind        TEXT NOT NULL,   -- dhcp_lease | arp | switch_port | flow | process
    value       TEXT NOT NULL,
    confidence  REAL NOT NULL,
    source      TEXT NOT NULL,   -- endpoint | tap | dhcp | arp
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    UNIQUE(mac, kind, value)
);
CREATE INDEX IF NOT EXISTS edge_mac_idx ON edge(mac);
CREATE INDEX IF NOT EXISTS edge_value_idx ON edge(value);

CREATE TABLE IF NOT EXISTS incident (
    incident_id TEXT PRIMARY KEY,
    mac         TEXT,
    state       TEXT,
    severity    TEXT,
    verdict     TEXT,
    kill_ms     REAL,
    created_at  REAL,
    payload     TEXT
);
CREATE INDEX IF NOT EXISTS incident_mac_idx ON incident(mac);

CREATE TABLE IF NOT EXISTS audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT,
    at          REAL,
    kind        TEXT,     -- model_call | action | approval | tamper
    tier        TEXT,
    model       TEXT,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS audit_incident_idx ON audit(incident_id);
"""


@dataclass
class IdentityEdge:
    mac: str
    kind: str
    value: str
    confidence: float
    source: str


class IdentityGraph:
    """Durable identity graph plus the warm in-memory resolution index."""

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

        # Fast path indexes (in-memory, never hit disk).
        self._ip_to_mac: dict[str, str] = {}
        self._socket_to_mac: dict[tuple, str] = {}  # (ip, port) -> mac
        self._port_to_mac: dict[int, str] = {}  # NAT source port -> mac (masked egress)
        self._mac_meta: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ writes

    def upsert_identity(
        self,
        mac: str,
        hostname: Optional[str] = None,
        ip: Optional[str] = None,
        user: Optional[str] = None,
        switch_port: Optional[str] = None,
    ) -> None:
        ts = now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO identity (mac, hostname, ip, user, switch_port, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    hostname    = COALESCE(excluded.hostname, identity.hostname),
                    ip          = COALESCE(excluded.ip, identity.ip),
                    user        = COALESCE(excluded.user, identity.user),
                    switch_port = COALESCE(excluded.switch_port, identity.switch_port),
                    last_seen   = excluded.last_seen
                """,
                (mac, hostname, ip, user, switch_port, ts, ts),
            )
            self._conn.commit()
        meta = self._mac_meta.setdefault(mac, {"mac": mac})
        for key, value in (
            ("hostname", hostname),
            ("ip", ip),
            ("user", user),
            ("switch_port", switch_port),
        ):
            if value is not None:
                meta[key] = value
        if ip:
            self._ip_to_mac[ip] = mac

    def add_edge(self, edge: IdentityEdge) -> None:
        ts = now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO edge (mac, kind, value, confidence, source, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac, kind, value) DO UPDATE SET
                    confidence = MAX(edge.confidence, excluded.confidence),
                    last_seen  = excluded.last_seen
                """,
                (edge.mac, edge.kind, edge.value, edge.confidence, edge.source, ts, ts),
            )
            self._conn.commit()

    # ------------------------------------------------------- fast-path indexes

    def index_socket(self, ip: str, port: int, mac: str) -> None:
        """Bind an active local socket to a MAC. Hot path lookup key."""
        self._socket_to_mac[(ip, int(port))] = mac
        self._port_to_mac[int(port)] = mac

    def index_ip(self, ip: str, mac: str) -> None:
        self._ip_to_mac[ip] = mac

    def forget_host(self, mac: str) -> None:
        """Drop fast-path entries for a MAC (used when a lease expires)."""
        self._ip_to_mac = {ip: m for ip, m in self._ip_to_mac.items() if m != mac}
        self._socket_to_mac = {k: m for k, m in self._socket_to_mac.items() if m != mac}
        self._port_to_mac = {p: m for p, m in self._port_to_mac.items() if m != mac}

    def resolve(self, ip: str, port: Optional[int] = None) -> tuple[Optional[str], str]:
        """Resolve a flow endpoint to a MAC.

        Returns ``(mac, method)``; ``mac`` is None when unattributed, and the
        method string explains which join produced the answer -- or why none did.
        """
        if port is not None:
            mac = self._socket_to_mac.get((ip, int(port)))
            if mac:
                return mac, "process_socket"
        mac = self._ip_to_mac.get(ip)
        if mac:
            return mac, "dhcp_arp_lease"
        if port is not None:
            # Masked egress: the wire only shows the shared public IP, so the
            # NAT source port is the only handle left. This is the unmasking
            # join NETRA exists for.
            mac = self._port_to_mac.get(int(port))
            if mac:
                return mac, "nat_port_unmask"
        return None, "no_identity_edge_for_source"

    def identity_of(self, mac: str) -> dict[str, Any]:
        meta = dict(self._mac_meta.get(mac, {"mac": mac}))
        with self._lock:
            row = self._conn.execute("SELECT * FROM identity WHERE mac = ?", (mac,)).fetchone()
        if row:
            for key in ("hostname", "ip", "user", "switch_port"):
                if row[key]:
                    meta.setdefault(key, row[key])
        return meta

    def edges_of(self, mac: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, value, confidence, source, first_seen, last_seen"
                " FROM edge WHERE mac = ? ORDER BY kind",
                (mac,),
            ).fetchall()
        return [dict(r) for r in rows]

    def all_identities(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM identity ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------- incidents

    def save_incident(self, incident) -> None:
        payload = incident.to_dict()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incident (incident_id, mac, state, severity, verdict, kill_ms, created_at, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    mac = excluded.mac, state = excluded.state, severity = excluded.severity,
                    verdict = excluded.verdict, kill_ms = excluded.kill_ms, payload = excluded.payload
                """,
                (
                    incident.incident_id,
                    incident.mac,
                    incident.state.value,
                    incident.final_verdict.severity.value if incident.final_verdict else None,
                    incident.final_verdict.verdict.value if incident.final_verdict else None,
                    payload.get("kill_latency_ms"),
                    incident.created_at,
                    json.dumps(payload, default=str),
                ),
            )
            self._conn.commit()

    def get_incident(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM incident WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def recent_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM incident ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    # ----------------------------------------------------------------- audit

    def audit(
        self,
        incident_id: Optional[str],
        kind: str,
        detail: str,
        tier: str = "",
        model: str = "",
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit (incident_id, at, kind, tier, model, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (incident_id, now(), kind, tier, model, detail),
            )
            self._conn.commit()

    def audit_trail(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT at, kind, tier, model, detail FROM audit WHERE incident_id = ? ORDER BY id",
                (incident_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        with self._lock:
            identities = self._conn.execute("SELECT COUNT(*) c FROM identity").fetchone()["c"]
            incidents = self._conn.execute("SELECT COUNT(*) c FROM incident").fetchone()["c"]
            edges = self._conn.execute("SELECT COUNT(*) c FROM edge").fetchone()["c"]
        return {
            "identities": identities,
            "incidents": incidents,
            "edges": edges,
            "fast_index_sockets": len(self._socket_to_mac),
            "fast_index_ips": len(self._ip_to_mac),
            "fast_index_ports": len(self._port_to_mac),
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
