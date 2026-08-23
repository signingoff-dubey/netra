"""NETRA command line.

    python main.py demo                  end-to-end: baseline, attack, kill, report
    python main.py demo --attack agent_tamper
    python main.py serve                 orchestrator + live dashboard
    python main.py baseline              build and report a benign baseline
    python main.py attacks               list the prewritten attack scripts
    python main.py doctor                check tiers, deps, and capture mode
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys

from netra.config import CONFIG
from netra.mesh import Mesh
from netra.sim import attacks as attack_lib


def setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(name)-20s %(message)s",
        datefmt="%H:%M:%S",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)


# --------------------------------------------------------------------- output

def hr(title: str = "") -> None:
    print(f"\n{'=' * 78}")
    if title:
        print(title)
        print("=" * 78)


def print_incident(incident) -> None:
    d = incident.to_dict()
    identity = d["identity"] or {}
    print(f"\n  incident   {d['incident_id']}   state={d['state']}")
    print(f"  flow       {d['flow']['src_ip']}:{d['flow']['src_port']} -> "
          f"{d['flow']['dst_ip']}:{d['flow']['dst_port']}  "
          f"{d['flow']['bytes_out']:,}B out")
    print(f"  egress     {d['flow']['public_ip']} (shared)")
    if d["mac"]:
        print(f"  ATTRIBUTED {d['mac']}  host={identity.get('hostname', '?')}  "
              f"user={identity.get('user', '?')}")
    else:
        print(f"  UNATTRIBUTED  reason={d['unattributed_reason']}")
    if d["score"]:
        print(f"  score      {d['score']['score']} ({d['score']['severity']})")
        for reason in d["score"]["reasons"][:4]:
            print(f"               - {reason}")
    for verdict in d["verdicts"]:
        print(f"  verdict    [{verdict['tier']:>12}/{verdict['model']}] "
              f"{verdict['verdict']}/{verdict['severity']} "
              f"conf={verdict['confidence']} in {verdict['latency_ms']}ms")
    for action in d["actions"]:
        print(f"  action     {action['action']} rst={action.get('tcp_rst')} "
              f"fw={action.get('firewall')} rolled_back={action.get('rolled_back')}")
    if d["kill_latency_ms"] is not None:
        budget = CONFIG.response.kill_latency_budget_s * 1000
        mark = "PASS" if d["kill_latency_ms"] <= budget else "OVER BUDGET"
        print(f"  KILL       first packet -> severed: {d['kill_latency_ms']}ms  [{mark}]")
    print("  stages     " + " -> ".join(
        f"{s['stage']}(+{s['since_first_packet_ms']}ms)" for s in d["latency_breakdown"]
    ))


# ---------------------------------------------------------------- subcommands

async def cmd_demo(args) -> int:
    mesh = Mesh(hosts=args.hosts, db_path=args.db)
    await mesh.start()

    hr("PHASE 1 -- baseline (synthetic benign traffic)")
    baseline = await mesh.warm_baseline(seconds=args.baseline)
    print(json.dumps(baseline, indent=2))

    hr(f"PHASE 2 -- attack: {args.attack}")
    await mesh.keep_benign_running()
    result = await mesh.fire(args.attack, host_name=args.host)
    print(f"  {result['description']}")
    print(f"  source host {result['host']} ({result['mac']}) behind {mesh.net.public_ip}")
    await asyncio.sleep(args.dwell)

    hr("PHASE 3 -- incidents")
    incidents = mesh.incidents_for_flows(result["flow_ids"])
    if not incidents:
        print("  no incident raised for the attack flows")
    for incident in incidents[: args.max_incidents]:
        print_incident(incident)

    hr("PHASE 4 -- mesh stats")
    print(json.dumps(mesh.stats(), indent=2, default=str))

    expect = result["expect"]
    attributed = [i for i in incidents if i.mac == result["mac"]]
    severed = [i for i in incidents if i.kill_latency is not None]
    tamper = [e for e in mesh.events if e.get("type") == "tamper"]
    kills = [i.kill_latency for i in severed]

    hr("VERDICT")
    ok = True
    if expect["must_attribute"]:
        good = bool(attributed)
        ok &= good
        print(f"  [{'PASS' if good else 'FAIL'}] attributed to the correct MAC ({result['mac']})")
    if expect["must_sever"]:
        good = bool(severed)
        ok &= good
        print(f"  [{'PASS' if good else 'FAIL'}] malicious flow severed")
        if kills:
            fastest = min(kills) * 1000
            in_budget = fastest <= CONFIG.response.kill_latency_budget_s * 1000
            ok &= in_budget
            print(f"  [{'PASS' if in_budget else 'FAIL'}] first packet -> kill "
                  f"{fastest:.0f}ms (budget {CONFIG.response.kill_latency_budget_s * 1000:.0f}ms)")
    if expect["must_raise_tamper"]:
        good = bool(tamper)
        ok &= good
        print(f"  [{'PASS' if good else 'FAIL'}] tamper signal raised ({len(tamper)} signals)")

    await mesh.stop()
    print(f"\n  RESULT: {'PASS' if ok else 'FAIL'}\n")
    return 0 if ok else 1


async def cmd_baseline(args) -> int:
    mesh = Mesh(hosts=args.hosts, db_path=args.db)
    await mesh.start()
    stats = await mesh.warm_baseline(seconds=args.baseline)
    print(json.dumps(stats, indent=2))
    print(json.dumps(mesh.stats(), indent=2, default=str))
    await mesh.stop()
    return 0


async def cmd_doctor(args) -> int:
    import importlib

    hr("NETRA doctor")
    print(f"  python           {sys.version.split()[0]}")
    print(f"  capture mode     {CONFIG.capture_mode}")
    print(f"  response mode    {CONFIG.response.mode}")
    print(f"  bus              {CONFIG.bus}")
    print(f"  db               {CONFIG.db_path}")
    print(f"  kill budget      {CONFIG.response.kill_latency_budget_s}s")
    print(f"  auto-action      confidence >= {CONFIG.response.auto_action_threshold}, "
          f"severity >= {CONFIG.response.auto_action_min_severity}")

    print("\n  dependencies")
    for module, need in [
        ("fastapi", "dashboard"), ("uvicorn", "dashboard"), ("psutil", "host-mode sensor"),
        ("sklearn", "isolation forest"), ("numpy", "isolation forest"),
        ("httpx", "LLM tiers"), ("scapy", "live capture / RST (optional)"),
        ("redis", "redis bus (optional)"),
    ]:
        try:
            importlib.import_module(module)
            print(f"    ok       {module:<10} ({need})")
        except ImportError:
            print(f"    missing  {module:<10} ({need})")

    print("\n  triage tiers")
    mesh = Mesh(hosts=2, db_path=":memory:")
    availability = await mesh.ai.probe()
    labels = {
        "local": f"Ollama {CONFIG.ai.ollama_model}",
        "fast_hosted": f"Groq {CONFIG.ai.groq_model}",
        "adjudication": f"Gemini {CONFIG.ai.gemini_model}",
        "heuristic": "deterministic rules (always on)",
    }
    for tier, label in labels.items():
        state = "reachable" if availability.get(tier) else "unavailable"
        print(f"    {state:<12} {tier:<14} {label}")
    if not any(availability.get(t) for t in ("local", "fast_hosted", "adjudication")):
        print("\n  No model tier is reachable. NETRA still runs: the deterministic")
        print("  tier adjudicates and every verdict stays auditable.")
    return 0


def cmd_attacks(args) -> int:
    hr("prewritten attack scripts")
    for name, attack in sorted(attack_lib.ATTACKS.items()):
        e = attack.expect
        print(f"\n  {name}")
        print(f"    {attack.description}")
        print(f"    expect: score>={e.min_score} attribute={e.must_attribute} "
              f"sever={e.must_sever} tamper={e.must_raise_tamper}")
    print()
    return 0


async def cmd_serve(args) -> int:
    from netra.dashboard.server import serve

    await serve(host=args.bind, port=args.port, hosts=args.hosts, db_path=args.db)
    return 0


# ------------------------------------------------------------------------ cli

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netra", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--hosts", type=int, default=8, help="simulated hosts behind the NAT egress")
    parser.add_argument("--db", default=None, help="SQLite path (default: netra.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="full end-to-end run")
    demo.add_argument("--attack", default="bulk_exfil", choices=sorted(attack_lib.ATTACKS))
    demo.add_argument("--host", default=None, help="source host (hostname/MAC/IP)")
    demo.add_argument("--baseline", type=float, default=10.0, help="baseline seconds")
    demo.add_argument("--dwell", type=float, default=6.0, help="seconds to observe the attack")
    demo.add_argument("--max-incidents", type=int, default=3)

    base = sub.add_parser("baseline", help="build a benign baseline and report")
    base.add_argument("--baseline", type=float, default=12.0)

    serve = sub.add_parser("serve", help="orchestrator + live dashboard")
    serve.add_argument("--bind", default=CONFIG.host)
    serve.add_argument("--port", type=int, default=CONFIG.port)

    sub.add_parser("attacks", help="list prewritten attack scripts")
    sub.add_parser("doctor", help="environment and tier check")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    if args.command == "attacks":
        return cmd_attacks(args)
    handler = {
        "demo": cmd_demo,
        "baseline": cmd_baseline,
        "serve": cmd_serve,
        "doctor": cmd_doctor,
    }[args.command]
    try:
        return asyncio.run(handler(args))
    except KeyboardInterrupt:
        print("\ninterrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
