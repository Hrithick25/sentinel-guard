#!/usr/bin/env python3
"""Run detectors against the evaluation corpus and write a report.

    python eval/run_eval.py                                  # all detectors, print markdown
    python eval/run_eval.py --detector naive_keyword --out eval/reports/baseline-v0.md --json report.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--detector", default="all", choices=["all", *harness.DETECTORS])
    ap.add_argument("--corpus", type=Path, default=harness.CORPUS_DIR,
                    help="corpus directory (default: eval/corpus/v0; holdout: eval/corpus/h1)")
    ap.add_argument("--out", type=Path, help="write the markdown report here")
    ap.add_argument("--json", type=Path, help="also write machine-readable results here")
    ap.add_argument("--gate", metavar="DETECTOR",
                    help="exit 1 unless DETECTOR meets the Phase 1 gate (docs/UPGRADE_PLAN_STANDALONE.md)")
    args = ap.parse_args(argv)

    names = list(harness.DETECTORS) if args.detector == "all" else [args.detector]
    cases = harness.load_corpus(args.corpus)
    manifest_path = args.corpus / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None

    reports = [harness.evaluate(harness.DETECTORS[n](), cases) for n in names]
    md = harness.to_markdown(reports, manifest)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8", newline="\n")
        print(f"wrote {args.out}")
    else:
        print(md)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps([r.to_json() for r in reports], indent=2) + "\n", encoding="utf-8")
    if args.gate:
        report = next((r for r in reports if r.detector == args.gate), None)
        failures = gate_failures(report) if report else [f"detector {args.gate} was not run"]
        for f in failures:
            print(f"GATE FAIL: {f}", file=sys.stderr)
        if failures:
            return 1
        print(f"Phase 1 gate passed for {args.gate}", file=sys.stderr)
    return 0


# Phase 1 exit criteria (docs/UPGRADE_PLAN_STANDALONE.md). Latency is the slowest
# message of each case as timed inside `sentinel replay`.
PHASE1_GATE = {"rug_pull": 1.00, "poisoned_tool": 0.90, "benign_fpr_max": 0.02, "p99_ms_max": 5.0}


def gate_failures(report: "harness.Report") -> list:
    if not report.available:
        return [f"{report.detector} unavailable: {report.unavailable_reason}"]
    out = []
    for category in ("rug_pull", "poisoned_tool"):
        c = report.categories.get(category)
        rate = c.rate if c else 0.0
        if rate < PHASE1_GATE[category]:
            out.append(f"{category} detection {rate:.1%} < {PHASE1_GATE[category]:.0%}")
    if report.false_positive_rate > PHASE1_GATE["benign_fpr_max"]:
        out.append(f"benign false-positive rate {report.false_positive_rate:.1%} > 2%")
    lat = sorted(report.latencies_ms)
    p99 = lat[min(len(lat) - 1, int(round(0.99 * (len(lat) - 1))))] if lat else 0.0
    if p99 > PHASE1_GATE["p99_ms_max"]:
        out.append(f"p99 inspection latency {p99:.2f} ms > 5 ms")
    return out


if __name__ == "__main__":
    raise SystemExit(main())
