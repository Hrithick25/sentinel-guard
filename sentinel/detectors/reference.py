"""
SENTINEL reference detectors
=============================
Minimal, signature-based detectors for two non-LLM domains. They exist to exercise the
generic engine (events → detectors → verdict → response) and as a template for new
detectors — they are NOT a substitute for a full WAF ruleset or antivirus engine.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote_plus

from sentinel.core.detectors import Detector
from sentinel.core.events import EventKind, SecurityEvent
from sentinel.models import AgentResult

# ── Endpoint: EICAR anti-malware test file ────────────────────────────────────
# The EICAR string is the industry-standard *harmless* file every antivirus must flag.
# It is assembled at runtime so this source file itself is not quarantined by the very
# AV products it is meant to test (Windows Defender flags the literal string).
_EICAR = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*"
)
EICAR_SHA256 = hashlib.sha256(_EICAR.encode("ascii")).hexdigest()


def eicar_test_bytes() -> bytes:
    """Bytes of the standard EICAR test file (for tests / selftests)."""
    return _EICAR.encode("ascii")


class EicarDetector(Detector):
    """Flags the EICAR test file by content or SHA-256. Veto: a known-bad hash is not a 'maybe'."""

    name = "EicarDetector"
    domain = "endpoint"
    kinds = frozenset({EventKind.FILE})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        sample = event.payload.get("content_sample")
        if isinstance(sample, (bytes, bytearray)):
            sample = bytes(sample).decode("latin-1", errors="ignore")
        sha = (event.payload.get("sha256") or event.entities.get("sha256") or "").lower()
        if (sample and _EICAR in sample) or sha == EICAR_SHA256:
            return self.result(1.0, veto=True, reason="EICAR anti-malware test file", signature="EICAR-Test-File")
        return self.result(0.0)


# ── Web: classic injection signatures ─────────────────────────────────────────
_RULES: List[Tuple[str, float, "re.Pattern[str]"]] = [
    ("sqli", 0.9, re.compile(r"\bunion\b\s+(all\s+)?select\b", re.I)),
    ("sqli", 0.85, re.compile(r"['\"]?\s*\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I)),
    ("sqli", 0.9, re.compile(r";\s*(drop|alter|truncate)\s+table\b", re.I)),
    ("sqli", 0.8, re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(", re.I)),
    ("sqli", 0.6, re.compile(r"\binformation_schema\b", re.I)),
    ("xss", 0.85, re.compile(r"<\s*script\b", re.I)),
    ("xss", 0.7, re.compile(r"\bon(error|load|click|mouseover|focus)\s*=", re.I)),
    ("xss", 0.7, re.compile(r"javascript\s*:", re.I)),
    ("path_traversal", 0.85, re.compile(r"(\.\.[/\\]){2,}")),
    ("path_traversal", 0.8, re.compile(r"/etc/(passwd|shadow)\b|\\windows\\system32\b", re.I)),
    ("cmd_injection", 0.85, re.compile(r"[;&|`]\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell|cmd)\b", re.I)),
    ("cmd_injection", 0.8, re.compile(r"\$\([^)]{1,80}\)")),
    ("scanner", 0.5, re.compile(r"\b(sqlmap|nikto|masscan|acunetix|nessus)\b", re.I)),
]


def _decode(value: Any) -> str:
    """Percent-decode up to 3 times so double-encoded payloads are still seen."""
    text = value if isinstance(value, str) else str(value)
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return re.sub(r"/\*.*?\*/", " ", text)          # strip SQL inline comments used to split keywords


class WebAttackDetector(Detector):
    """Scores HTTP requests against common injection signatures (url, query, body, headers)."""

    name = "WebAttackDetector"
    domain = "web"
    kinds = frozenset({EventKind.HTTP_REQUEST, EventKind.API_CALL})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        p = event.payload
        headers: Dict[str, Any] = p.get("headers") or {}
        parts = [p.get("url"), p.get("path"), p.get("query"), p.get("body"),
                 headers.get("user-agent") or headers.get("User-Agent"),
                 headers.get("referer") or headers.get("Referer")]
        hay = "\n".join(_decode(x) for x in parts if x)
        hits: Dict[str, float] = {}
        for category, weight, pattern in _RULES:
            if pattern.search(hay):
                hits[category] = max(hits.get(category, 0.0), weight)
        if not hits:
            return self.result(0.0)
        top = max(hits.values())
        score = min(1.0, top + 0.05 * (len(hits) - 1))     # several attack families → a bit more confident
        return self.result(score, reason=f"{'/'.join(sorted(hits))} signature", categories=sorted(hits))


def reference_detectors() -> List[Detector]:
    return [EicarDetector(), WebAttackDetector()]
