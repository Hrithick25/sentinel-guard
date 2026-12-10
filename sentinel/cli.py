"""
SENTINEL command line
=====================
    sentinel version
    sentinel selftest                 # exercise the engine end-to-end (no network, no services)
    sentinel gateway [--local] ...    # run the LLM gateway (optionally zero-infra with SQLite)
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import List, Optional


def _version() -> str:
    from sentinel import __version__
    return __version__


async def _selftest() -> int:
    from sentinel.core import (
        EventKind, LocalEventStore, LocalPolicy, SecurityEngine, SecurityEvent, DetectorRegistry,
    )
    from sentinel.detectors.reference import eicar_test_bytes, reference_detectors
    from sentinel.models import Decision

    store = LocalEventStore(":memory:")
    engine = SecurityEngine(DetectorRegistry(reference_detectors()), policy=LocalPolicy(),
                            store=store, dry_run=True)

    cases = [
        ("clean file",          SecurityEvent(kind=EventKind.FILE, payload={"path": "C:/docs/notes.txt", "content_sample": "hello"}), Decision.ALLOW),
        ("EICAR test file",     SecurityEvent(kind=EventKind.FILE, payload={"path": "C:/tmp/eicar.com", "content_sample": eicar_test_bytes()}), Decision.BLOCK),
        ("normal web request",  SecurityEvent(kind=EventKind.HTTP_REQUEST, payload={"method": "GET", "url": "/products?id=42"}), Decision.ALLOW),
        ("SQL injection",       SecurityEvent(kind=EventKind.HTTP_REQUEST, payload={"method": "GET", "url": "/products?id=1%20UNION%20SELECT%20password%20FROM%20users"}, entities={"src_ip": "203.0.113.9"}), Decision.BLOCK),
        ("XSS in body",         SecurityEvent(kind=EventKind.API_CALL, payload={"method": "POST", "url": "/comment", "body": "<script>alert(1)</script>"}), Decision.BLOCK),
        ("no detector (flow)",  SecurityEvent(kind=EventKind.NETWORK_FLOW, payload={"dst": "198.51.100.7:443"}), Decision.ALLOW),
    ]
    failures = 0
    print(f"SENTINEL {_version()} self-test — detectors: {', '.join(engine.registry.names())}\n")
    for label, event, expected in cases:
        v = await engine.submit(event)
        ok = v.decision == expected
        failures += not ok
        extra = " (unscanned)" if v.unscanned else ""
        print(f"  {'PASS' if ok else 'FAIL'}  {label:<22} → {v.decision.value:<7} score={v.score:.2f} "
              f"sev={v.severity.name:<8}{extra}")
    chain = store.verify_chain()
    acts = store.actions()
    print(f"\n  audit chain: {'intact' if chain.ok else 'BROKEN: ' + chain.reason} ({chain.checked} records)")
    print(f"  response actions (dry-run): {len(acts)}")
    for a in reversed(acts):
        print(f"    - {a['action']:<16} {a['target'] or '':<22} [{a['status']}]")
    ok = failures == 0 and chain.ok
    print("\n" + ("All checks passed." if ok else f"{failures} check(s) failed."))
    return 0 if ok else 1


def gateway_main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel-gateway", description="Run the SENTINEL LLM gateway")
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    ap.add_argument("--reload", action="store_true")
    ap.add_argument("--local", action="store_true",
                    help="zero-infrastructure mode: SQLite database, in-memory cache, no Kafka")
    args = ap.parse_args(argv)
    if args.local:
        os.environ.setdefault("DATABASE_BACKEND", "sqlite")
        os.environ.setdefault("REDIS_URL", "")
        os.environ.setdefault("KAFKA_BOOTSTRAP_SERVERS", "")
    try:
        import uvicorn
    except ImportError:
        print("The gateway needs the server extras:  pip install \"sentinel-guardrails-sdk[server]\"", file=sys.stderr)
        return 2
    uvicorn.run("sentinel.gateway.main:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="sentinel", description="SENTINEL security platform")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("version", help="print the version")
    sub.add_parser("selftest", help="exercise the detection engine end-to-end")
    sub.add_parser("gateway", help="run the LLM gateway (see: sentinel gateway --help)")
    if argv and argv[0] == "gateway":
        return gateway_main(argv[1:])
    args = ap.parse_args(argv)
    if args.cmd == "version":
        print(_version())
        return 0
    if args.cmd == "selftest":
        return asyncio.run(_selftest())
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
