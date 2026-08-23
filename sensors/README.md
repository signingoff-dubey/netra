# NETRA endpoint sensors

Three builds of one sensor. The Python build in `netra/agents/endpoint.py` is the reference; the Go and Rust builds here exist so NETRA can be deployed onto endpoints where a Python runtime is unwelcome — a locked-down server, a container base image with no interpreter, an appliance.

All three emit the identical `EndpointReport` shape defined in `netra/core/models.py`. Divergence between builds is a bug, never a variant.

---

## Contract

Wire contract version **1.1.0**, asserted in three places that must agree:

| Build | Constant |
|-------|----------|
| Python | `WIRE_CONTRACT_VERSION` in `netra/core/models.py` |
| Go | `ContractVersion` in `sensors/go/report.go` |
| Rust | `CONTRACT_VERSION` in `sensors/rust/src/report.rs` |

`tests/test_sensor_conformance.py` fails if they drift. Bumping the contract means bumping all three and rebuilding the native sensors — the ingest endpoint rejects a stale build rather than accepting a report it cannot fully trust.

A report carries: the MAC (the primary identity key), IP, hostname, user, current process↔socket bindings, sockets closed within the last 3 seconds, and the local ARP table.

The recently-closed window matters more than it looks. A connection NETRA severs in milliseconds would otherwise vanish from the next report, and a vanished socket is indistinguishable from one a tampered agent is hiding. Reporting it as recently closed is what keeps the tamper signal honest.

---

## Building

Neither toolchain is required to run NETRA — the demo, the dashboard, and the Python sensor work without them.

```bash
# Go
cd sensors/go && go build -o netra-sensor .

# Rust
cargo build --release --manifest-path sensors/rust/Cargo.toml
```

Both are dependency-free by design: Go uses only the standard library, and the Rust build has an empty `[dependencies]` table — JSON encoding and the HTTP POST are hand-rolled against `std`. A sensor is deployed onto endpoints that are not ours to add supply chain to.

---

## Running

```bash
# one report as JSON on stdout -- what the conformance suite reads
./netra-sensor --once

# stream reports into a running mesh
./netra-sensor --orchestrator 127.0.0.1:8000 --interval 1
```

Reports are POSTed to `/api/sensor/report` on the dashboard/orchestrator process, validated against the contract, and published onto the same bus topic the in-process Python sensors use. From there they are indistinguishable to the correlation agent, which is the point.

A failed post is logged and dropped rather than buffered. Stale host truth is worse than a gap: the correlation agent reads silence as a possible tamper signal, and that is the honest reading.

---

## Platform coverage

| | Sockets | ARP | Identity |
|---|---------|-----|----------|
| Linux | `/proc/net/{tcp,tcp6,udp,udp6}` joined to `/proc/<pid>/fd` inodes | `/proc/net/arp` | `/sys/class/net` |
| Windows | `netstat -ano` + `tasklist` | `arp -a` | `ipconfig /all` |
| macOS / BSD | `lsof -i` | `arp -an` | `ifconfig` |

Sockets owned by processes the sensor cannot read are reported with `pid 0` and process `unknown` rather than dropped — an unreadable owner is still a real connection, and dropping it would hand an attacker a blind spot.

Neither build needs privileges for its own host's sockets. Running elevated widens what is visible; it does not change the report shape.

---

## Conformance

```bash
python -m pytest tests/test_sensor_conformance.py
```

The suite validates the Python reference build, then looks for each native build in order: `NETRA_SENSOR_GO` / `NETRA_SENSOR_RUST` pointing at a binary, a prebuilt binary in `sensors/<impl>/`, or a toolchain it can compile the source with. When it finds none of the three it skips that build rather than assuming it correct.

With the toolchains installed it also runs `go vet ./...` and `cargo test`.
