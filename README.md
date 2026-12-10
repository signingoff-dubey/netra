# NETRA

[![tests](https://github.com/signingoff-dubey/netra/actions/workflows/tests.yml/badge.svg)](https://github.com/signingoff-dubey/netra/actions/workflows/tests.yml)

> **Network Entity Tracing & Response Agent-mesh** — multi-agent insider threat detection, attribution, and response.

## Latest Release: v0.3.0 — working prototype

NETRA runs a mesh of cooperating agents over a synthetic enterprise network. Sensor agents on endpoints and a tap agent on the wire feed one correlation engine that resolves traffic hidden behind shared or masked public IPs back to a single **MAC address**. Behavioural scoring and a tiered LLM triage pipeline turn that attribution into an adjudicated verdict, and the response agent severs the connection at the edge — inside a one-second budget, without waiting for an analyst.

> *"Someone on this network is exfiltrating data through a VPN egress shared by forty other users. NETRA finds the MAC address behind it in under a second, and kills the connection before the second packet leaves."*

---

## Quick Start

```bash
python -m venv .venv && .venv/Scripts/activate       # Windows
# python -m venv .venv && source .venv/bin/activate  # macOS / Linux

pip install fastapi uvicorn httpx psutil scikit-learn numpy

python main.py doctor          # environment, dependency, and tier check
python main.py demo            # baseline -> attack -> attribution -> kill -> verdict
python main.py serve           # orchestrator + live dashboard on :8000
```

No API keys, no Docker, no root, and no network hardware are required. With no model tier reachable, the deterministic tier adjudicates and the run still completes end to end.

---

## Why

Perimeter tools see a flow: `10.0.4.1 → 203.0.113.9, port 443, 40MB transferred`. What they do not see is **who** — NAT, shared VPN concentrators, and proxy egress collapse dozens of internal identities into one public IP. Insider threat actors exploit exactly that blind spot. NETRA closes it by watching traffic from both sides — the wire and the endpoint — and fusing them into one identity graph keyed on MAC address.

Full framing in `problem_statement.md`.

---

## Threat Model

**Trusted network, untrusted user.** The attacker holds legitimate access (employee, contractor, embedded device) but abuses it — data exfiltration, lateral movement, unauthorized access to segmented resources, or covering tracks by riding shared egress.

NETRA is *not* designed to defeat traffic that never touches infrastructure it has visibility into (for example, a fully external attacker behind a VPN NETRA does not operate). That boundary is stated up front, not discovered in Q&A.

---

## Capabilities

| Capability | State |
|------------|-------|
| Endpoint sensor agent — process↔socket bindings, MAC, ARP/DHCP state, versioned wire contract | Python reference build implemented (`sim` and `host` modes) |
| Go and Rust sensor builds on the same wire contract, dependency-free | Implemented and verified — vet/test clean, cross-compiled, conforming reports from a real host |
| Sensor ingest — native builds report over HTTP, validated against the contract before anything trusts them | Implemented (`POST /api/sensor/report`) |
| Network tap agent — wire-truth 5-tuple flow metadata, no payload inspection | Implemented (`sim` emulated wire, `live` scapy capture) |
| Identity correlation — MAC ⇄ switch port ⇄ DHCP lease ⇄ ARP ⇄ observed 5-tuple | Implemented, MAC-keyed throughout |
| Agent-tamper detection — silent agents and endpoint/wire divergence raise their own signal | Implemented |
| Anomaly scoring — per-MAC z-score on the fast path, isolation forest as second opinion, with feature-level explanations | Implemented |
| Orchestrated AI triage — one layer owns routing, prompt assembly, timeouts, fallback, strict verdict schema, and audit | Implemented |
| Tiered escalation — deterministic rules → Ollama `qwen2.5:7b` → Groq → Gemini adjudication | Implemented, degrades cleanly when a tier is unreachable |
| Multi-agent orchestration — incident state machine over a message bus (in-memory or Redis) | Implemented |
| Sub-second interception — first packet → severed within a measured budget, fast path concurrent with deliberation | Implemented, latency reported per stage |
| Active response — TCP RST injection and firewall rule push, with rollback on an overturned verdict | Implemented (`simulated` by default, `real` mode opt-in) |
| Human-in-the-loop — autonomous action only above the confidence/severity threshold, the rest queue for approval | Implemented, approve/dismiss exposed on the dashboard |
| Live attribution dashboard — public IP → NAT hop → MAC → device → behaviour, with a latency timeline | Implemented (FastAPI + WebSocket) |
| Test suite — unit coverage plus an end-to-end run asserting attribution, containment, and the latency budget | Implemented (156 tests, no skips) |
| SNMP switch-port quarantine against a mock target | Planned (stretch, PRD FR16) |

---

## Non-Goals

- Deanonymizing traffic that never traverses infrastructure NETRA taps or has an agent on
- Multi-site / distributed enterprise deployment
- Full SIEM/SOAR replacement — NETRA is a detection, attribution, and response probe, not a ticketing or compliance platform
- Mobile agent support (desktop/server endpoints only)
- Encrypted payload inspection — NETRA reasons over metadata (flow patterns, identity, timing), never DPI into TLS content

---

## Architecture

```
┌─────────────────┐        ┌──────────────────────┐
│ Endpoint Agents │        │  Network Tap Agent   │
│ (proc↔socket,   │        │ (SPAN/mirror port,   │
│  MAC, ARP, DHCP)│        │   wire-truth flows)  │
└────────┬────────┘        └──────────┬───────────┘
         │                            │
         └─────────────┬──────────────┘
                       ▼
          ┌────────────────────────┐
          │   Correlation Agent    │
          │  MAC ⇄ Port ⇄ DHCP     │
          │  ⇄ ARP ⇄ 5-tuple flow  │
          └───────────┬────────────┘
                      ▼
          ┌────────────────────────┐
          │     Anomaly Agent      │
          │  baseline + deviation  │
          │        scoring         │
          └───────────┬────────────┘
                      ▼
   ┌──────────────────────────────────────┐
   │   AI Orchestration + Triage Tiers     │
   │  rules → qwen2.5:7b → Groq → Gemini   │
   └───────────────────┬───────────────────┘
                       ▼
          ┌────────────────────────┐
          │   Orchestrator Agent   │
          │ incident state machine │
          └───────────┬────────────┘
                      ▼
          ┌────────────────────────┐
          │     Response Agent     │
          │  TCP RST / FW rule /   │
          │ switch-port quarantine │
          └───────────┬────────────┘
                      ▼
          ┌────────────────────────┐
          │     Live Dashboard     │
          └────────────────────────┘
```

The fast path — tap → in-memory MAC lookup → deterministic scoring → response — owns the one-second budget. The triage tiers adjudicate concurrently to confirm, escalate, or roll back. Rationale in `techstack.md`; the path split is recorded as ISSUE-002 in `issues.md`.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Core agents | Python 3.10+ (`asyncio`) |
| Endpoint sensor | Python reference build; Go (stdlib only) and Rust (no crates) builds on the same wire contract |
| Endpoint telemetry | `psutil`, OS ARP/DHCP table reads |
| Packet capture | Emulated wire by default, `scapy` for live capture |
| Message bus | In-memory by default, Redis Streams optional (`NETRA_BUS=redis`) |
| Identity graph | SQLite, with an in-memory index serving the fast path |
| Anomaly detection | `scikit-learn` — isolation forest + z-score |
| LLM triage | Deterministic rules → Ollama `qwen2.5:7b` → Groq → Gemini |
| Active response | Simulated gateway by default; `iptables`/`nftables` and raw-socket TCP RST via `scapy` in real mode |
| Dashboard | FastAPI + WebSocket |

Full rationale, including rejected options, in `techstack.md`.

---

## Project Documentation

NETRA is documented as a set of companion files kept alongside the code. They are maintained in the working repository and are not published here; this section records what each one owns.

| Document | What it answers |
|----------|-----------------|
| `prd.md` | The product requirements document — 21 functional requirements (FR1–FR21), success criteria including the sub-second interception floor, the explicit out-of-scope list, and the open questions still being resolved |
| `problem_statement.md` | The attribution gap behind shared NAT, VPN, and proxy egress — who it affects and why existing tooling misses it |
| `techstack.md` | Every stack decision with its rationale and the alternatives rejected, including the fast-path / deliberation-path split |
| `pitch.md` | The demo pitch and narrative, derived from `NETRA Pitch.pptx` |
| `progress.md` | Version history, locked decisions, milestones, and git history |
| `issues.md` | Bug log with root causes and fixes, plus a watch-list of expected failure modes — read this before debugging |

Requirements referenced in this README trace back to `prd.md` by FR number. Where the code deviates from a source document, the reason is recorded in `issues.md`.

---

## File Structure

```
Netra/
├── main.py                  # CLI: demo, serve, baseline, attacks, doctor
├── netra/
│   ├── agents/
│   │   ├── endpoint.py      # sensor agent — sim and host modes
│   │   ├── tap.py           # network tap — sim and live capture
│   │   ├── correlation.py   # identity fusion, MAC-keyed
│   │   ├── anomaly.py       # baselining + deviation scoring
│   │   ├── orchestrator.py  # incident state machine
│   │   └── response.py      # RST injection, firewall push, rollback
│   ├── ai/
│   │   ├── orchestrator.py  # tier routing, timeouts, fallback, audit
│   │   ├── tiers.py         # rules / Ollama / Groq / Gemini tiers
│   │   ├── prompts.py       # prompt assembly
│   │   └── schema.py        # strict verdict schema and parsing
│   ├── core/
│   │   ├── bus.py           # message bus — memory or Redis Streams
│   │   ├── contract.py      # sensor report validation at the process boundary
│   │   └── models.py        # wire contract and domain models
│   ├── sim/
│   │   ├── network.py       # emulated NAT gateway and hosts
│   │   ├── traffic.py       # deterministic benign traffic generator
│   │   └── attacks.py       # prewritten attacks + expected detections
│   ├── storage/graph.py     # identity graph + event store (SQLite)
│   ├── dashboard/server.py  # FastAPI + WebSocket dashboard
│   ├── config.py            # environment-driven configuration
│   └── mesh.py              # wires the agent mesh together
├── sensors/
│   ├── go/                  # Go sensor build (stdlib only)
│   └── rust/                # Rust sensor build (no crates)
├── tests/                   # unit, conformance, and end-to-end suites
├── requirements.txt         # runtime dependencies
├── .env.example             # configuration template
├── prd.md                   # product requirements (FR1–FR21)
├── problem_statement.md     # the attribution gap
├── techstack.md             # stack decisions and rationale
├── pitch.md                 # demo pitch
├── progress.md              # versions, decisions, git history
├── issues.md                # bug log with fixes
├── NETRA Pitch.pptx         # source pitch deck
└── README-netra.pdf         # source README (historical)
```

---

## Commands

| Command | Purpose |
|---------|---------|
| `python main.py demo` | Full run: benign baseline → attack → attribution → severed connection → PASS/FAIL verdict |
| `python main.py demo --attack agent_tamper` | Run a specific attack script |
| `python main.py serve` | Orchestrator plus the live attribution dashboard |
| `python main.py baseline` | Build and report a benign baseline only |
| `python main.py attacks` | List the prewritten attack scripts and their expected detections |
| `python main.py doctor` | Check dependencies, capture mode, response mode, and tier reachability |

Common flags: `--hosts N` (simulated hosts behind the NAT egress), `--db PATH`, `--baseline SECONDS`, `--dwell SECONDS`, `-v`.

### Tests

```bash
pip install pytest
python -m pytest                    # full suite, end-to-end runs included
python -m pytest -m "not slow"      # unit suite only
```

The suite covers the verdict schema, the sensor ingest contract, the identity graph and its unmasking joins, anomaly scoring, tier routing and failure handling, containment and rollback, the sensor wire contract, and an end-to-end run that asserts attribution, containment, the latency budget, and the absence of false-positive kills. The sensor conformance cases run against the Python reference build and skip any build that is not present — point `NETRA_SENSOR_GO` or `NETRA_SENSOR_RUST` at a binary to hold it to the same contract.

### Attack Scripts

`bulk_exfil`, `slow_beacon`, `lateral_scan`, `off_hours_transfer`, `agent_tamper`, `agent_kill`. Each carries its own expected-detection assertion — attribution, severing, tamper signal, and minimum score — so a demo run reports PASS or FAIL rather than a wall of logs.

---

## Configuration

Configuration is environment-driven, with defaults that run fully offline. Secrets never live in source; a local `.env` is loaded if present and must not be committed.

| Variable | Description | Default |
|----------|-------------|---------|
| `GROQ_API_KEY` | Groq API key — tier 2 triage | unset (tier skipped) |
| `GEMINI_API_KEY` | Gemini API key — tier 3 adjudication | unset (tier skipped) |
| `OLLAMA_HOST` | Ollama endpoint | `http://localhost:11434` |
| `OLLAMA_MODEL` | Local triage model | `qwen2.5:7b` |
| `GROQ_MODEL` | Groq model | `llama-3.3-70b-versatile` |
| `GEMINI_MODEL` | Gemini model | `gemini-2.0-flash` |
| `NETRA_BUS` | Message bus — `memory` or `redis` | `memory` |
| `REDIS_URL` | Redis Streams URL when `NETRA_BUS=redis` | `redis://localhost:6379` |
| `NETRA_DB_PATH` | SQLite identity graph path | `netra.db` |
| `NETRA_CAPTURE_MODE` | `sim` or `live` packet capture | `sim` |
| `NETRA_RESPONSE_MODE` | `simulated` or `real` containment | `simulated` |
| `NETRA_AUTO_ACTION_THRESHOLD` | Confidence floor for autonomous response | `0.85` |
| `NETRA_AUTO_ACTION_SEVERITY` | Severity floor for autonomous response | `high` |
| `NETRA_KILL_BUDGET` | Interception budget, seconds | `1.0` |
| `NETRA_ESCALATE_CONFIDENCE` | Escalate to the next tier below this confidence | `0.75` |
| `NETRA_SEED` | Deterministic simulation seed | `1337` |
| `NETRA_HOST` / `NETRA_PORT` | Dashboard bind address | `127.0.0.1:8000` |

Optional local LLM tier:

```bash
ollama pull qwen2.5:7b
```

---

## Operating Modes

NETRA defaults to a fully synthetic environment: simulated hosts behind an emulated NAT gateway, deterministically seeded benign traffic, and committed attack scripts. No physical switch, SPAN port, or production traffic is required or assumed.

Live modes exist and are opt-in. `NETRA_CAPTURE_MODE=live` sniffs a real interface via scapy, and `NETRA_RESPONSE_MODE=real` pushes firewall rules and injects TCP RST packets. Both need elevated privileges, and real mode takes containment action against live connections — run it only on infrastructure you are authorized to operate.

---

## Status

Working prototype. The full pipeline — sensing, attribution, scoring, tiered triage, containment, and dashboard — runs end to end against the synthetic environment, and all six attack scripts meet their expected-detection assertions with no false-positive kills. Measured first-packet-to-severed latency in the offline configuration sits in the single-digit to low tens of milliseconds, well inside the one-second budget.

All three sensor builds are compiled and verified. The Go build vets clean and compiles for Windows, Linux, macOS, and FreeBSD; the Rust build passes its unit tests and checks warning-free for Windows, Linux, and macOS. Both were run on a real host and produced conforming reports with live process↔socket bindings. The full suite is 156 tests with no skips.

Remaining work is tracked in `progress.md`: running the native sensors against a live orchestrator over HTTP ingest, exercising the Linux collection path on an actual Linux host, pcap replay, and the SNMP quarantine stretch goal.

---

## Changelog

### v0.2.0 — 2026-08-23
- Implemented the agent mesh: endpoint sensor, network tap, correlation, anomaly, orchestrator, and response agents over a pluggable message bus
- Implemented the AI orchestration layer — tier routing, prompt assembly, timeouts, fallback, strict verdict schema, and audit — across deterministic, Ollama, Groq, and Gemini tiers
- Implemented the fast path with per-stage latency instrumentation against the one-second interception budget
- Added the synthetic environment: emulated NAT gateway, deterministic benign traffic, and six prewritten attack scripts with expected-detection assertions
- Added the SQLite identity graph and event store, backed by an in-memory index on the fast path
- Added the live attribution dashboard (FastAPI + WebSocket) with analyst approve/dismiss
- Added the `main.py` CLI: `demo`, `serve`, `baseline`, `attacks`, `doctor`
- Environment-driven configuration with offline-capable defaults

### v0.3.0 — 2026-08-23
- Added the Go and Rust endpoint sensor builds on the shared wire contract — dependency-free, with Linux, Windows, and macOS/BSD collection paths
- Added `POST /api/sensor/report`: out-of-process sensors report over HTTP and are validated against the contract before anything downstream keys an identity on them (`netra/core/contract.py`)
- Conformance suite now locates a native build, or compiles one when the toolchain is present, and runs `go vet` / `cargo test` alongside it
- Suite grew to 151 tests

### v0.2.1 — 2026-08-23
- Added the test suite: schema, identity graph, anomaly scoring, tier routing and failure handling, containment and rollback, sensor conformance, and end-to-end pipeline runs
- Added `requirements.txt`, `.env.example`, `pytest.ini`, and `.gitignore`

### v0.1.0 — 2026-08-20
- Initial documentation set: `prd.md`, `problem_statement.md`, `techstack.md`, `pitch.md`, `progress.md`, `issues.md`, `README.md`
- Locked: synthetic-only environment, MAC as primary identity key, ≤ 1s first-packet-to-kill floor, three-language endpoint sensor, `qwen2.5:7b` local tier, single AI orchestration layer

---

## License

TBD.
