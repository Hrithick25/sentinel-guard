"""
SENTINEL Advanced Web / API Firewall Detectors
===============================================
Production-grade web attack detectors for HTTP requests and API calls covering:
SQL injection, XSS, SSRF, XXE, command injection, bot detection, directory
traversal, and API abuse patterns.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote_plus

from sentinel.core.detectors import Detector
from sentinel.core.events import EventKind, SecurityEvent
from sentinel.models import AgentResult

logger = logging.getLogger("sentinel.detectors.advanced_web")

_WEB_KINDS = frozenset({EventKind.HTTP_REQUEST, EventKind.API_CALL})


def _decode(value: Any) -> str:
    """Percent-decode up to 3 times so multi-encoded payloads are caught. Strip SQL comments."""
    text = value if isinstance(value, str) else str(value)
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    # Strip SQL inline comments used to split keywords
    return re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)


def _extract_all_text(event: SecurityEvent) -> str:
    """
    Concatenate all relevant textual fields from an HTTP/API event payload.

    Pulls from: url, path, query, body, and selected headers
    (user-agent, referer, x-forwarded-for, authorization, cookie).
    """
    p = event.payload
    headers: Dict[str, Any] = p.get("headers") or {}

    def _h(*names: str) -> str:
        for n in names:
            v = headers.get(n) or headers.get(n.lower()) or headers.get(n.upper())
            if v:
                return str(v)
        return ""

    parts: List[str] = []
    for field in ("url", "path", "query", "body"):
        val = p.get(field)
        if val:
            parts.append(_decode(val))

    for header in ("user-agent", "referer", "x-forwarded-for", "authorization", "cookie"):
        val = _h(header)
        if val:
            parts.append(_decode(val))

    # Also include raw query parameters dict values
    params = p.get("params") or p.get("query_params") or {}
    if isinstance(params, dict):
        for v in params.values():
            if v:
                parts.append(_decode(str(v)))

    return "\n".join(parts)


# ── AdvancedSQLiDetector ──────────────────────────────────────────────────────

_SQLI_RULES: List[Tuple[float, re.Pattern]] = [
    # UNION-based
    (0.95, re.compile(r"\bunion\b\s+(all\s+)?select\b", re.I)),
    # Blind timing
    (0.9,  re.compile(r"\bsleep\s*\(\s*\d+\s*\)", re.I)),
    (0.9,  re.compile(r"\bwaitfor\s+delay\b", re.I)),
    (0.9,  re.compile(r"\bpg_sleep\s*\(", re.I)),
    # Error-based
    (0.9,  re.compile(r"\bextractvalue\s*\(", re.I)),
    (0.9,  re.compile(r"\bupdatexml\s*\(", re.I)),
    (0.85, re.compile(r"\bexp\s*\(~\s*\(select", re.I)),
    # Stacked queries
    (0.9,  re.compile(r";{1,2}\s*(drop|alter|truncate|create|insert|update|delete)\s+", re.I)),
    # Classic OR/AND tautology
    (0.85, re.compile(r"['\"]?\s*\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+", re.I)),
    # Information schema
    (0.75, re.compile(r"\binformation_schema\b", re.I)),
    (0.75, re.compile(r"\bsysobjects\b|\bsyscolumns\b", re.I)),
    # Hex encoding bypass
    (0.8,  re.compile(r"\b0x[0-9a-fA-F]{4,}\b")),
    # Comment-based bypass
    (0.7,  re.compile(r"--\s*$|#\s*$", re.M)),
    (0.7,  re.compile(r"/\*.*?\*/", re.DOTALL)),
    # Benchmark
    (0.8,  re.compile(r"\bbenchmark\s*\(\s*\d+", re.I)),
    # HTML entity bypass
    (0.65, re.compile(r"&(amp|lt|gt|quot|apos);.*?\b(select|union|drop)\b", re.I)),
    # URL-encoded keywords (double encoded)
    (0.75, re.compile(r"%27|%22|%3B|%2D%2D")),  # ' " ; --
]


class AdvancedSQLiDetector(Detector):
    """
    Advanced SQL injection detector with 15+ patterns covering UNION, blind, error-based,
    stacked queries, and encoding bypass techniques.
    """

    name = "AdvancedSQLi"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _SQLI_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        # Multiple patterns → higher confidence
        score = min(1.0, top + 0.03 * (len(matched_scores) - 1))
        return self.result(score, reason=f"SQL injection: {len(matched_scores)} pattern(s) matched", pattern_count=len(matched_scores))


# ── XSSDetector ───────────────────────────────────────────────────────────────

_XSS_RULES: List[Tuple[float, re.Pattern]] = [
    (0.95, re.compile(r"<\s*script\b", re.I)),
    (0.9,  re.compile(r"</\s*script\s*>", re.I)),
    (0.85, re.compile(r"\bon(error|load|click|mouseover|focus|blur|change|submit|keyup|keydown)\s*=", re.I)),
    (0.9,  re.compile(r"javascript\s*:", re.I)),
    (0.85, re.compile(r"<\s*svg\b[^>]*>.*?on\w+\s*=", re.I | re.DOTALL)),
    (0.85, re.compile(r"<\s*iframe\b", re.I)),
    (0.8,  re.compile(r"<\s*object\b", re.I)),
    (0.8,  re.compile(r"<\s*embed\b", re.I)),
    (0.85, re.compile(r"<\s*img\b[^>]*\bon\w+\s*=", re.I)),
    # DOM clobbering
    (0.75, re.compile(r"<\s*(a|form)\b[^>]*\bname\s*=\s*[\"']?(body|document|location|cookie)", re.I)),
    # Data URI XSS
    (0.8,  re.compile(r"data\s*:\s*text/html", re.I)),
    # vbscript
    (0.9,  re.compile(r"vbscript\s*:", re.I)),
    # Expression CSS
    (0.8,  re.compile(r"\bexpression\s*\(", re.I)),
]


class XSSDetector(Detector):
    """
    Cross-Site Scripting (XSS) detector: script tags, event handlers, javascript: protocol,
    SVG/iframe/object injection, and DOM clobbering patterns.
    """

    name = "XSSDetector"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _XSS_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        score = min(1.0, top + 0.03 * (len(matched_scores) - 1))
        return self.result(score, reason=f"XSS: {len(matched_scores)} pattern(s) matched", pattern_count=len(matched_scores))


# ── SSRFDetector ──────────────────────────────────────────────────────────────

_SSRF_RULES: List[Tuple[float, re.Pattern]] = [
    (0.9,  re.compile(r"\blocalhost\b", re.I)),
    (0.9,  re.compile(r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}")),
    (0.85, re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")),
    (0.85, re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    (0.85, re.compile(r"\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")),
    (0.95, re.compile(r"\b169\.254\.\d{1,3}\.\d{1,3}\b")),   # AWS metadata
    (0.9,  re.compile(r"169\.254\.169\.254")),                 # EC2 metadata endpoint
    (0.95, re.compile(r"\bfile://", re.I)),
    (0.9,  re.compile(r"\bdict://", re.I)),
    (0.9,  re.compile(r"\bgopher://", re.I)),
    (0.85, re.compile(r"\bftp://", re.I)),
    # Internal hostnames
    (0.75, re.compile(r"https?://[^/]*\.(internal|local|intranet|corp)\b", re.I)),
    # IPv6 loopback
    (0.9,  re.compile(r"\[::1\]|::1")),
    # Cloud metadata endpoints
    (0.95, re.compile(r"metadata\.google\.internal", re.I)),
    (0.95, re.compile(r"169\.254\.170\.2")),  # ECS metadata
]


class SSRFDetector(Detector):
    """
    Server-Side Request Forgery (SSRF) detector: internal IPs, localhost,
    cloud metadata endpoints, and dangerous URL schemes in request parameters.
    """

    name = "SSRFDetector"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _SSRF_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        score = min(1.0, top + 0.02 * (len(matched_scores) - 1))
        return self.result(score, reason=f"SSRF: {len(matched_scores)} internal target indicator(s)", pattern_count=len(matched_scores))


# ── XXEDetector ───────────────────────────────────────────────────────────────

_XXE_RULES: List[Tuple[float, re.Pattern]] = [
    (0.95, re.compile(r"<!DOCTYPE\b[^>]*\[", re.I)),
    (0.9,  re.compile(r"<!ENTITY\b", re.I)),
    (0.95, re.compile(r"\bSYSTEM\s+['\"]file:", re.I)),
    (0.9,  re.compile(r"\bSYSTEM\s+['\"]http:", re.I)),
    (0.9,  re.compile(r"\bSYSTEM\s+['\"]https:", re.I)),
    # Parameter entities
    (0.9,  re.compile(r"<!ENTITY\s+%\s+\w+", re.I)),
    # XInclude
    (0.85, re.compile(r"\bxi:include\b", re.I)),
    (0.85, re.compile(r"xmlns:xi\s*=", re.I)),
]


class XXEDetector(Detector):
    """
    XML External Entity (XXE) injection detector: DOCTYPE ENTITY patterns,
    SYSTEM references, and XInclude directives.
    """

    name = "XXEDetector"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _XXE_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        score = min(1.0, top + 0.02 * (len(matched_scores) - 1))
        return self.result(score, reason=f"XXE injection: {len(matched_scores)} pattern(s) matched", pattern_count=len(matched_scores))


# ── CommandInjectionDetector ──────────────────────────────────────────────────

_CMD_RULES: List[Tuple[float, re.Pattern]] = [
    (0.9,  re.compile(r";id\b|;\s*id\b", re.I)),
    (0.95, re.compile(r"\|\s*whoami\b", re.I)),
    (0.9,  re.compile(r"`[^`]{1,100}`")),
    (0.9,  re.compile(r"\$\([^)]{1,100}\)")),
    (0.85, re.compile(r"&&\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell|cmd)\b", re.I)),
    (0.85, re.compile(r"\|\s*(cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell|cmd)\b", re.I)),
    (0.9,  re.compile(r";\s*(wget|curl)\s+http", re.I)),
    (0.9,  re.compile(r"\|\s*nc\s+-", re.I)),
    (0.9,  re.compile(r";\s*bash\s+-i", re.I)),
    (0.9,  re.compile(r"\|\s*bash\b", re.I)),
    (0.85, re.compile(r"\|\s*sh\b", re.I)),
    (0.9,  re.compile(r";\s*powershell\b", re.I)),
    # Windows-specific
    (0.9,  re.compile(r"\bcmd(\.exe)?\s+/[cCkK]", re.I)),
    (0.85, re.compile(r"\bnslookup\b.*\|", re.I)),
    # Newline injection
    (0.8,  re.compile(r"%0[aAdD].*\b(ls|id|cat|wget|curl)\b", re.I)),
]


class CommandInjectionDetector(Detector):
    """
    OS command injection detector: shell metacharacter chains, pipe-to-shell patterns,
    backtick/dollar-paren substitutions, and Windows CMD injection.
    """

    name = "CmdInjection"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _CMD_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        score = min(1.0, top + 0.03 * (len(matched_scores) - 1))
        return self.result(score, reason=f"Command injection: {len(matched_scores)} pattern(s) matched", pattern_count=len(matched_scores))


# ── BotDetector ───────────────────────────────────────────────────────────────

_BOT_UA_HIGH: List[Tuple[float, re.Pattern]] = [
    (0.95, re.compile(r"\bsqlmap\b", re.I)),
    (0.95, re.compile(r"\bnikto\b", re.I)),
    (0.9,  re.compile(r"\bmasscan\b", re.I)),
    (0.9,  re.compile(r"\bnessus\b", re.I)),
    (0.9,  re.compile(r"\bnmap\b", re.I)),
    (0.9,  re.compile(r"\bburpsuite\b|burp\s+suite", re.I)),
    (0.85, re.compile(r"\bacunetix\b", re.I)),
    (0.85, re.compile(r"\bdirbuster\b", re.I)),
    (0.85, re.compile(r"\bwfuzz\b", re.I)),
    (0.8,  re.compile(r"\bhydra\b", re.I)),
    (0.7,  re.compile(r"\bpython-requests\b", re.I)),
    (0.3,  re.compile(r"^curl/", re.I)),
    (0.6,  re.compile(r"\bGo-http-client\b", re.I)),
    (0.6,  re.compile(r"\bwget\b", re.I)),
    (0.5,  re.compile(r"\bscrapy\b", re.I)),
]


class BotDetector(Detector):
    """
    Bot and scanner detector based on User-Agent strings.
    Scanner/exploit tools score high; curl/generic HTTP clients score low.
    Missing User-Agent scores 0.4.
    """

    name = "BotDetector"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        p = event.payload
        headers: Dict[str, Any] = p.get("headers") or {}

        ua = (
            headers.get("user-agent")
            or headers.get("User-Agent")
            or headers.get("USER-AGENT")
            or ""
        )

        if not ua.strip():
            return self.result(0.4, reason="Missing User-Agent header", user_agent="<empty>")

        for weight, pattern in _BOT_UA_HIGH:
            if pattern.search(ua):
                return self.result(weight, reason=f"Bot/scanner User-Agent detected", user_agent=ua[:120])

        return self.result(0.0)


# ── DirectoryTraversalDetector ────────────────────────────────────────────────

_TRAV_RULES: List[Tuple[float, re.Pattern]] = [
    (0.9,  re.compile(r"(\.\.[/\\]){2,}")),
    (0.9,  re.compile(r"(%2e%2e%2f|%2e%2e/|\.\.%2f){1,}", re.I)),
    (0.9,  re.compile(r"%252e%252e%252f", re.I)),          # double-encoded
    (0.85, re.compile(r"\x00|\%00")),                       # null byte
    (0.95, re.compile(r"/etc/passwd\b", re.I)),
    (0.95, re.compile(r"/etc/shadow\b", re.I)),
    (0.9,  re.compile(r"[/\\]windows[/\\]system32\b", re.I)),
    (0.85, re.compile(r"\b\.env\b")),
    (0.9,  re.compile(r"\.git[/\\]config\b", re.I)),
    (0.85, re.compile(r"\bwp-config\.php\b", re.I)),
    (0.85, re.compile(r"\bweb\.config\b", re.I)),
    (0.8,  re.compile(r"\bboot\.ini\b", re.I)),
    (0.85, re.compile(r"/proc/self/", re.I)),
]


class DirectoryTraversalDetector(Detector):
    """
    Directory/path traversal detector: ../ sequences, URL-encoded variants,
    null bytes, and sensitive file path targets.
    """

    name = "DirTraversal"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        hay = _extract_all_text(event)
        if not hay:
            return self.result(0.0)

        matched_scores: List[float] = []
        for weight, pattern in _TRAV_RULES:
            if pattern.search(hay):
                matched_scores.append(weight)

        if not matched_scores:
            return self.result(0.0)

        top = max(matched_scores)
        score = min(1.0, top + 0.03 * (len(matched_scores) - 1))
        return self.result(score, reason=f"Directory traversal: {len(matched_scores)} pattern(s) matched", pattern_count=len(matched_scores))


# ── APIAbuseDetector ──────────────────────────────────────────────────────────

_ONE_MB = 1_048_576


class APIAbuseDetector(Detector):
    """
    API abuse detector: oversized payloads, excessive parameter counts,
    and content-type mismatches.
    """

    name = "APIAbuse"
    domain = "web"
    kinds = _WEB_KINDS

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        p = event.payload
        indicators = []
        max_score = 0.0

        # Payload size
        body = p.get("body", "")
        body_size = len(body.encode("utf-8")) if isinstance(body, str) else len(body or b"")
        if body_size > _ONE_MB:
            indicators.append(f"body_size={body_size}")
            max_score = max(max_score, 0.5)

        # Parameter count
        params = p.get("params") or p.get("query_params") or {}
        if isinstance(params, dict) and len(params) > 50:
            indicators.append(f"param_count={len(params)}")
            max_score = max(max_score, 0.4)

        # Content-type mismatch
        headers: Dict[str, Any] = p.get("headers") or {}
        ct = (
            headers.get("content-type")
            or headers.get("Content-Type")
            or headers.get("CONTENT-TYPE")
            or ""
        )
        method = p.get("method", "").upper()
        if method in ("GET", "HEAD", "DELETE") and ct and "application/" in ct.lower():
            indicators.append(f"content-type={ct} on {method}")
            max_score = max(max_score, 0.3)

        if not indicators:
            return self.result(0.0)

        return self.result(max_score, reason=f"API abuse: {'; '.join(indicators)}", indicators=indicators)


__all__ = [
    "AdvancedSQLiDetector",
    "XSSDetector",
    "SSRFDetector",
    "XXEDetector",
    "CommandInjectionDetector",
    "BotDetector",
    "DirectoryTraversalDetector",
    "APIAbuseDetector",
]
