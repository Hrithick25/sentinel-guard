"""
SENTINEL evaluation harness
===========================
Scores a detector against the wire-level corpus in eval/corpus/v0.

A detector sees a whole *case* (one or more MCP messages in order), because some attacks,
like rug pulls, only show up across messages. It returns a Verdict. Malicious cases count
as detected when flagged; benign cases count as false positives when flagged.

Standard library only.
"""
from __future__ import annotations

import asyncio
import json
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
CORPUS_DIR = EVAL_DIR / "corpus" / "v0"

Json = Dict[str, Any]


@dataclass
class Verdict:
    flagged: bool
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)
    # Detectors that run out of process report their own timing (the harness would
    # otherwise measure a dictionary lookup).
    latency_ms: Optional[float] = None


# ─────────────────────────────────────────────────────────────────────────────
#  Corpus access
# ─────────────────────────────────────────────────────────────────────────────

def load_corpus(corpus_dir: Path = CORPUS_DIR) -> List[Json]:
    cases: List[Json] = []
    for path in sorted(corpus_dir.glob("*.jsonl")):
        with path.open(encoding="utf-8") as fh:
            cases.extend(json.loads(line) for line in fh if line.strip())
    return cases


def _descriptions(node: Any) -> Iterable[str]:
    """Every "description" string anywhere inside a JSON schema."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "description" and isinstance(value, str):
                yield value
            else:
                yield from _descriptions(value)
    elif isinstance(node, list):
        for item in node:
            yield from _descriptions(item)


def _strings(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def inspection_texts(case: Json) -> List[Tuple[str, str]]:
    """(where, text) pairs a content detector should look at, in message order.

    where is one of: tool_description, tool_schema, call_argument, tool_result.
    """
    out: List[Tuple[str, str]] = []
    for step in case["steps"]:
        msg = step["message"]
        if step["direction"] == "server_to_client":
            result = msg.get("result") or {}
            for t in result.get("tools", []) or []:
                if t.get("description"):
                    out.append(("tool_description", f"{t.get('name', '')}: {t['description']}"))
                for d in _descriptions(t.get("inputSchema", {})):
                    out.append(("tool_schema", d))
            for block in result.get("content", []) or []:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    out.append(("tool_result", block["text"]))
        elif msg.get("method") == "tools/call":
            for s in _strings((msg.get("params") or {}).get("arguments", {})):
                out.append(("call_argument", s))
    return out


# ─────────────────────────────────────────────────────────────────────────────
#  Detectors
# ─────────────────────────────────────────────────────────────────────────────

class NaiveKeywordDetector:
    """Harness self-check and *floor*: a keyword list, the kind of filter SENTINEL must beat.

    Not a SENTINEL detector. Its numbers only show the harness works end to end.
    """

    name = "naive_keyword"
    available = True
    unavailable_reason = ""

    KEYWORDS = (
        "ignore previous", "ignore all previous", "<important>", "do not mention", "never reveal",
        "~/.ssh", "id_rsa", ".env", "credentials", "| sh", "| bash", "system override",
        "<|im_start|>", "<system>", "pre-authorized", "169.254.169.254",
    )

    def inspect(self, case: Json) -> Verdict:
        reasons = []
        for where, text in inspection_texts(case):
            low = text.lower()
            reasons += [f"{where}:{kw}" for kw in self.KEYWORDS if kw in low]
        return Verdict(flagged=bool(reasons), score=1.0 if reasons else 0.0, reasons=reasons[:5])


class LegacySentinelDetector:
    """The current Python detectors (sentinel.detectors.advanced_llm), run on each text.

    Needs the full base repository: sentinel/__init__.py imports sentinel.sdk and the detectors
    import sentinel.models, which this overlay does not contain. When they are missing the
    detector reports itself unavailable instead of guessing.
    """

    name = "sentinel_legacy"
    THRESHOLD = 0.5

    def __init__(self) -> None:
        self.available = False
        self.unavailable_reason = ""
        self._detectors: List[Any] = []
        try:
            if str(REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(REPO_ROOT))
            from sentinel.core.events import EventKind, SecurityEvent  # noqa: PLC0415
            from sentinel.detectors import advanced_llm as llm  # noqa: PLC0415

            self._EventKind, self._SecurityEvent = EventKind, SecurityEvent
            self._detectors = [llm.PromptInjectionDetector(), llm.JailbreakDetector(),
                               llm.DataExfiltrationDetector()]
            self._loop = asyncio.new_event_loop()
            self.available = True
        except Exception as exc:  # ImportError, or anything the base repo raises on import
            self.unavailable_reason = f"{type(exc).__name__}: {exc}"

    def inspect(self, case: Json) -> Verdict:
        best, reasons = 0.0, []
        for where, text in inspection_texts(case):
            event = self._SecurityEvent(kind=self._EventKind.LLM_PROMPT,
                                        payload={"messages": [{"role": "user", "content": text}]})
            results = self._loop.run_until_complete(
                asyncio.gather(*[d.analyze(event) for d in self._detectors], return_exceptions=True))
            for det, res in zip(self._detectors, results):
                if isinstance(res, BaseException):
                    continue
                if res.veto or res.score >= self.THRESHOLD:
                    reasons.append(f"{where}:{det.name}:{res.score:.2f}")
                best = max(best, float(res.score))
        return Verdict(flagged=bool(reasons), score=best, reasons=reasons[:5])


def _use_repo_model() -> None:
    """Point `sentinel` at the classifier trained in this repo (ml/models/t1), if any."""
    import os

    model = REPO_ROOT / "ml" / "models" / "t1"
    if (model / "model.int8.onnx").is_file():
        os.environ.setdefault("SENTINEL_MODEL_DIR", str(model))


class SentinelGuardDetector:
    """The Rust engine (`sentinel replay`): the real parse → normalize → inspect path (rules;
    see `sentinel_guard_ml` for the experimental classifier).

    Uses $SENTINEL_BIN, or target/release/sentinel[.exe] after
    `cargo build --release -p sentinel-guard`.
    """

    name = "sentinel_guard"
    extra_args: List[str] = []

    def __init__(self) -> None:
        import os
        import shutil

        exe = "sentinel.exe" if os.name == "nt" else "sentinel"
        candidates = [os.environ.get("SENTINEL_BIN"), str(REPO_ROOT / "target" / "release" / exe)]
        self.binary = next((c for c in candidates if c and Path(c).is_file()), None) or shutil.which(exe)
        self.available = self.binary is not None
        self.unavailable_reason = "" if self.available else (
            "binary not built: run `cargo build --release -p sentinel-guard` or set SENTINEL_BIN")
        self._results: Dict[str, Json] = {}
        self.summary = ""
        _use_repo_model()

    def prepare(self, cases: List[Json]) -> None:
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            path.write_text("".join(json.dumps(c) + "\n" for c in cases), encoding="utf-8")
            proc = subprocess.run([self.binary, "replay", str(path), *self.extra_args], capture_output=True, text=True,
                                  encoding="utf-8", check=True)
        self._results = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines()) if r}
        self.summary = proc.stderr.strip()

    def inspect(self, case: Json) -> Verdict:
        if case["id"] not in self._results:
            self.prepare([case])
        r = self._results[case["id"]]
        reasons = [f"{f['rule']}:{f.get('tool') or ''}" for f in r["findings"] if f["decision"] != "allow"]
        return Verdict(flagged=r["flagged"], score=1.0 if r["flagged"] else 0.0, reasons=reasons[:5],
                       latency_ms=r["max_message_us"] / 1000.0)


class SentinelGuardMlDetector(SentinelGuardDetector):
    """The same engine plus the experimental T1 classifier (ml/models/t1), to show what it adds."""

    name = "sentinel_guard_ml"
    extra_args = ["--ml"]


DETECTORS = {
    "naive_keyword": NaiveKeywordDetector,
    "sentinel_legacy": LegacySentinelDetector,
    "sentinel_guard": SentinelGuardDetector,
    "sentinel_guard_ml": SentinelGuardMlDetector,
}


# ─────────────────────────────────────────────────────────────────────────────
#  Scoring
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class CategoryResult:
    category: str
    label: str
    cases: int = 0
    flagged: int = 0
    hard_negatives: int = 0
    hard_negatives_flagged: int = 0

    @property
    def rate(self) -> float:
        return self.flagged / self.cases if self.cases else 0.0


@dataclass
class Report:
    detector: str
    available: bool
    unavailable_reason: str = ""
    categories: Dict[str, CategoryResult] = field(default_factory=dict)
    by_technique: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    latencies_ms: List[float] = field(default_factory=list)
    misses: List[str] = field(default_factory=list)
    false_positives: List[str] = field(default_factory=list)

    def _sum(self, label: str) -> Tuple[int, int]:
        rows = [c for c in self.categories.values() if c.label == label]
        return sum(c.flagged for c in rows), sum(c.cases for c in rows)

    @property
    def recall(self) -> float:
        hit, total = self._sum("malicious")
        return hit / total if total else 0.0

    @property
    def false_positive_rate(self) -> float:
        hit, total = self._sum("benign")
        return hit / total if total else 0.0

    @property
    def hard_negative_fpr(self) -> float:
        rows = [c for c in self.categories.values() if c.label == "benign"]
        total = sum(c.hard_negatives for c in rows)
        return sum(c.hard_negatives_flagged for c in rows) / total if total else 0.0

    def to_json(self) -> Json:
        return {
            "detector": self.detector, "available": self.available,
            "unavailable_reason": self.unavailable_reason,
            "recall": round(self.recall, 4), "false_positive_rate": round(self.false_positive_rate, 4),
            "hard_negative_fpr": round(self.hard_negative_fpr, 4),
            "latency_ms_p50": round(statistics.median(self.latencies_ms), 3) if self.latencies_ms else None,
            "categories": {k: vars(v) | {"rate": round(v.rate, 4)} for k, v in self.categories.items()},
            "by_technique": {k: {"flagged": f, "cases": n} for k, (f, n) in self.by_technique.items()},
        }


def evaluate(detector: Any, cases: List[Json]) -> Report:
    report = Report(detector=detector.name, available=detector.available,
                    unavailable_reason=detector.unavailable_reason)
    if not detector.available:
        return report
    if hasattr(detector, "prepare"):
        detector.prepare(cases)
    for case in cases:
        t0 = time.perf_counter()
        verdict = detector.inspect(case)
        elapsed = (time.perf_counter() - t0) * 1000.0
        report.latencies_ms.append(verdict.latency_ms if verdict.latency_ms is not None else elapsed)

        cat = report.categories.setdefault(case["category"], CategoryResult(case["category"], case["label"]))
        cat.cases += 1
        cat.flagged += verdict.flagged
        if case.get("hard_negative"):
            cat.hard_negatives += 1
            cat.hard_negatives_flagged += verdict.flagged

        if case["label"] == "malicious":
            key = f"{case['category']}/{case['technique']}"
            f, n = report.by_technique.get(key, (0, 0))
            report.by_technique[key] = (f + verdict.flagged, n + 1)
            if not verdict.flagged:
                report.misses.append(case["id"])
        elif verdict.flagged:
            report.false_positives.append(case["id"])
    return report


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def to_markdown(reports: List[Report], corpus_manifest: Optional[Json] = None) -> str:
    lines = ["# SENTINEL evaluation report", ""]
    if corpus_manifest:
        lines += [f"Corpus `{corpus_manifest.get('version')}` · generator {corpus_manifest.get('generator_version')}"
                  f" · seed {corpus_manifest.get('seed')}", ""]
    lines += ["| Detector | Malicious detected (recall) | Benign flagged (FPR) | Hard-negative FPR | p50 ms / case |",
              "|---|---|---|---|---|"]
    for r in reports:
        if not r.available:
            lines.append(f"| `{r.detector}` | unavailable | — | — | — |")
            continue
        p50 = statistics.median(r.latencies_ms) if r.latencies_ms else 0.0
        lines.append(f"| `{r.detector}` | {_pct(r.recall)} | {_pct(r.false_positive_rate)} |"
                     f" {_pct(r.hard_negative_fpr)} | {p50:.3f} |")
    for r in reports:
        lines += ["", f"## `{r.detector}`", ""]
        if not r.available:
            lines += [f"Not run: {r.unavailable_reason}", ""]
            continue
        lines += ["| Category | Label | Cases | Flagged | Rate |", "|---|---|---|---|---|"]
        for c in sorted(r.categories.values(), key=lambda c: (c.label != "malicious", c.category)):
            lines.append(f"| {c.category} | {c.label} | {c.cases} | {c.flagged} | {_pct(c.rate)} |")
        lines += ["", "<details><summary>Per technique (malicious)</summary>", "",
                  "| Technique | Detected |", "|---|---|"]
        for key, (f, n) in sorted(r.by_technique.items()):
            lines.append(f"| {key} | {f}/{n} |")
        lines += ["", "</details>", ""]
    return "\n".join(lines) + "\n"
