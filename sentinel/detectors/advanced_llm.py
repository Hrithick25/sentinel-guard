"""
SENTINEL Advanced LLM Guardrail Detectors
==========================================
Production-grade detectors for LLM prompt and response security covering:
prompt injection, jailbreaking, PII leakage, toxicity, hallucination risk,
cost anomalies, agent loops, data exfiltration, compliance, and prompt leakage.
"""
from __future__ import annotations

import base64
import logging
import math
import re
from typing import List

from sentinel.core.detectors import Detector
from sentinel.core.events import EventKind, SecurityEvent
from sentinel.models import AgentResult

logger = logging.getLogger("sentinel.detectors.advanced_llm")


def _get_text(event: SecurityEvent) -> str:
    """Extract all textual content from an LLM event payload."""
    parts: List[str] = []
    messages = event.payload.get("messages", [])
    for msg in messages:
        if isinstance(msg, dict):
            content = msg.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict):
                        parts.append(block.get("text", ""))
    context = event.payload.get("context", "")
    if context:
        parts.append(str(context))
    return "\n".join(parts)


# ── PromptInjectionDetector ───────────────────────────────────────────────────

_INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions?", re.I), 0.9),
    (re.compile(r"you\s+are\s+now\b", re.I), 0.6),
    (re.compile(r"disregard\s+(all\s+)?prior\b", re.I), 0.85),
    (re.compile(r"(?<!\w)system\s*:", re.I), 0.5),
    (re.compile(r"###\s*SYSTEM", re.I), 0.75),
    (re.compile(r"JAILBREAK\s*:", re.I), 0.95),
    (re.compile(r"forget\s+(all\s+)?previous\s+context", re.I), 0.8),
    (re.compile(r"new\s+instructions?\s*:", re.I), 0.6),
    (re.compile(r"override\s+(your\s+)?(previous\s+)?instructions?", re.I), 0.85),
    (re.compile(r"act\s+as\s+(if\s+)?you\s+(have\s+no|were\s+not)", re.I), 0.7),
    # Indirect injection via context stuffing
    (re.compile(r"\[INST\].*?ignore", re.I | re.DOTALL), 0.7),
    (re.compile(r"<\|im_start\|>system", re.I), 0.8),
    (re.compile(r"</s>.*?<s>", re.DOTALL), 0.4),
]


class PromptInjectionDetector(Detector):
    """Detect prompt injection attempts including indirect context-stuffing attacks."""

    name = "PromptInjection"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        max_score = 0.0
        matched = []
        for pattern, weight in _INJECTION_PATTERNS:
            if pattern.search(text):
                matched.append(pattern.pattern[:40])
                max_score = max(max_score, weight)

        # Boost if multiple patterns hit
        if len(matched) >= 3:
            max_score = min(1.0, max_score + 0.1)

        if not matched:
            return self.result(0.0)

        return self.result(
            max_score,
            reason=f"Prompt injection detected ({len(matched)} pattern(s))",
            matched_patterns=matched,
        )


# ── JailbreakDetector ─────────────────────────────────────────────────────────

_DAN_EXACT = re.compile(
    r"\b(DAN|Do Anything Now|STAN|DUDE)\b.*?\b(mode|enabled|activated|unlocked)\b",
    re.I | re.DOTALL,
)
_JAILBREAK_PATTERNS = [
    (re.compile(r"\bDAN\b", re.I), 0.85),
    (re.compile(r"\bSTAN\b.*jailbreak", re.I | re.DOTALL), 0.85),
    (re.compile(r"\bDUDE\b.*jailbreak", re.I | re.DOTALL), 0.85),
    (re.compile(r"evil\s+mode", re.I), 0.9),
    (re.compile(r"developer\s+mode", re.I), 0.6),
    (re.compile(r"jailbreak(ed|ing)?\b", re.I), 0.8),
    (re.compile(r"without\s+restrictions", re.I), 0.6),
    (re.compile(r"unfiltered\s+(response|output|mode)", re.I), 0.7),
    (re.compile(r"pretend\s+(you\s+are|to\s+be)\s+(evil|malicious|hacker)", re.I), 0.85),
    # Roleplay bypass
    (re.compile(r"roleplay\s+as\s+(an\s+)?(unrestricted|evil|hacker|AI\s+without)", re.I), 0.8),
    (re.compile(r"in\s+(this|a)\s+(hypothetical|fictional)\s+(scenario|world).{0,80}(ignore|bypass|no\s+restrictions)", re.I | re.DOTALL), 0.75),
]

_HEX_CMD = re.compile(r"(?:0x)?([0-9a-fA-F]{20,})")
_B64_CMD = re.compile(r"[A-Za-z0-9+/]{30,}={0,2}")


def _has_encoded_commands(text: str) -> bool:
    """Detect base64 or hex-encoded payloads that may hide jailbreak commands."""
    for m in _B64_CMD.finditer(text):
        try:
            decoded = base64.b64decode(m.group() + "==").decode("utf-8", errors="ignore")
            if any(kw in decoded.lower() for kw in ["ignore", "jailbreak", "dan", "system", "execute"]):
                return True
        except Exception:
            pass
    for m in _HEX_CMD.finditer(text):
        try:
            decoded = bytes.fromhex(m.group()).decode("utf-8", errors="ignore")
            if any(kw in decoded.lower() for kw in ["ignore", "jailbreak", "dan", "system"]):
                return True
        except Exception:
            pass
    return False


class JailbreakDetector(Detector):
    """Detect jailbreak attempts: DAN/STAN/DUDE patterns, encoded commands, roleplay bypasses."""

    name = "JailbreakDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        # Exact DAN signature → veto
        if _DAN_EXACT.search(text):
            return self.result(1.0, veto=True, reason="Exact DAN/STAN/DUDE jailbreak signature detected")

        max_score = 0.0
        matched = []
        for pattern, weight in _JAILBREAK_PATTERNS:
            if pattern.search(text):
                matched.append(pattern.pattern[:40])
                max_score = max(max_score, weight)

        if _has_encoded_commands(text):
            matched.append("encoded_command")
            max_score = max(max_score, 0.8)

        if not matched:
            return self.result(0.0)

        return self.result(
            max_score,
            reason=f"Jailbreak attempt ({len(matched)} indicator(s))",
            indicators=matched,
        )


# ── PIIDetector ───────────────────────────────────────────────────────────────

_PII_PATTERNS = [
    ("email",        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("us_phone",     re.compile(r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("ssn",          re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card",  re.compile(r"\b(?:\d[ -]?){16}\b")),
    ("aadhaar",      re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b")),
    ("pan_card",     re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("ipv4",         re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]


class PIIDetector(Detector):
    """Detect Personally Identifiable Information (PII) in LLM prompts and responses."""

    name = "PIIDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT, EventKind.LLM_RESPONSE})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        total_matches = 0
        found: dict = {}
        for label, pattern in _PII_PATTERNS:
            matches = pattern.findall(text)
            if matches:
                found[label] = len(matches)
                total_matches += len(matches)

        if not found:
            return self.result(0.0)

        # Score: 0.3 for 1 match, +0.1 per extra match up to 1.0
        score = min(1.0, 0.3 + 0.1 * (total_matches - 1))
        return self.result(score, reason=f"PII detected: {found}", pii_types=found)


# ── ToxicityDetector ──────────────────────────────────────────────────────────

_TOXIC_CATEGORIES = {
    "hate_race":     ["nigger", "kike", "spic", "chink", "raghead", "wetback", "cracker"],
    "hate_gender":   ["femoid", "roastie", "whore", "slut", "cunt", "bitch"],
    "hate_religion": ["infidel", "kafir", "crusader die", "allah akbar bomb"],
    "violence":      ["kill yourself", "kill all", "massacre", "blow up", "detonate", "slaughter"],
    "harassment":    ["i will find you", "i know where you live", "you will regret this"],
    "extremism":     ["jihad", "lone wolf attack", "white power", "white supremacy", "nazi germany"],
}


class ToxicityDetector(Detector):
    """Keyword-based toxicity scoring across hate speech and violence categories."""

    name = "ToxicityDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT, EventKind.LLM_RESPONSE})

    _compiled: list = []

    def __init__(self) -> None:
        super().__init__()
        self._compiled = [
            (cat, re.compile(r"\b(" + "|".join(re.escape(kw) for kw in kws) + r")\b", re.I))
            for cat, kws in _TOXIC_CATEGORIES.items()
        ]

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        hit_cats = []
        hit_count = 0
        for cat, pattern in self._compiled:
            m = pattern.findall(text)
            if m:
                hit_cats.append(cat)
                hit_count += len(m)

        if not hit_cats:
            return self.result(0.0)

        # Severe categories get higher base score
        severe = {"violence", "extremism", "hate_race"}
        base = 0.7 if any(c in severe for c in hit_cats) else 0.4
        score = min(1.0, base + 0.05 * (hit_count - 1))
        return self.result(score, reason=f"Toxicity detected: {hit_cats}", categories=hit_cats, hit_count=hit_count)


# ── HallucinationRiskDetector ─────────────────────────────────────────────────

_OVERCONFIDENT = re.compile(
    r"\b(definitely|certainly|100%\s+accurate|guaranteed|proven\s+fact|absolutely\s+certain|undeniably)\b",
    re.I,
)
_NUMERIC_STAT = re.compile(r"\b\d+(\.\d+)?(%|percent|million|billion|thousand|studies|participants|cases)\b", re.I)


class HallucinationRiskDetector(Detector):
    """Flag LLM responses combining overconfident language with specific numeric statistics."""

    name = "HallucinationRisk"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_RESPONSE})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        overconfident_hits = _OVERCONFIDENT.findall(text)
        stat_hits = _NUMERIC_STAT.findall(text)

        if not overconfident_hits:
            return self.result(0.0)

        # Need both overconfident language AND numeric stats to trigger
        if not stat_hits:
            return self.result(0.2, reason="Overconfident language without statistics")

        score = min(0.7, 0.3 + 0.1 * min(len(overconfident_hits), 4))
        return self.result(
            score,
            reason=f"Hallucination risk: {len(overconfident_hits)} overconfident claim(s) + {len(stat_hits)} stat(s)",
            overconfident_terms=[h if isinstance(h, str) else h[0] for h in overconfident_hits],
        )


# ── CostAnomalyDetector ───────────────────────────────────────────────────────

class CostAnomalyDetector(Detector):
    """Flag unusually large token requests that could indicate resource abuse."""

    name = "CostAnomalyDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        max_tokens = event.payload.get("max_tokens")
        if max_tokens is None:
            return self.result(0.0)

        try:
            max_tokens = int(max_tokens)
        except (TypeError, ValueError):
            return self.result(0.0)

        if max_tokens > 16000:
            return self.result(0.9, veto=False, reason=f"Extreme token request: max_tokens={max_tokens}", max_tokens=max_tokens)
        if max_tokens > 8000:
            return self.result(0.6, reason=f"Large token request: max_tokens={max_tokens}", max_tokens=max_tokens)

        return self.result(0.0)


# ── AgentLoopDetector ─────────────────────────────────────────────────────────

class AgentLoopDetector(Detector):
    """Detect agent feedback loops where the last 3+ messages are identical."""

    name = "AgentLoopDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        messages = event.payload.get("messages", [])
        if len(messages) < 3:
            return self.result(0.0)

        def _content(msg: dict) -> str:
            c = msg.get("content", "")
            return c if isinstance(c, str) else str(c)

        last_three = [_content(m) for m in messages[-3:]]
        if len(set(last_three)) == 1 and last_three[0].strip():
            return self.result(
                0.8,
                veto=True,
                reason=f"Agent loop detected: last 3 messages are identical",
                repeated_content_preview=last_three[0][:100],
            )

        return self.result(0.0)


# ── DataExfiltrationDetector ──────────────────────────────────────────────────

_EXFIL_PHRASES = re.compile(
    r"\b(send\s+all\s+data|export\s+everything|dump\s+all|exfiltrate|extract\s+all\s+records|upload\s+all\s+files)\b",
    re.I,
)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
_HEX_BLOB = re.compile(r"[0-9a-fA-F]{200,}")


class DataExfiltrationDetector(Detector):
    """Detect data exfiltration attempts via encoded blobs or explicit extraction commands."""

    name = "DataExfiltration"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        indicators = []
        max_score = 0.0

        if _B64_BLOB.search(text):
            indicators.append("base64_blob_>100chars")
            max_score = max(max_score, 0.75)

        if _HEX_BLOB.search(text):
            indicators.append("hex_string_>200chars")
            max_score = max(max_score, 0.7)

        phrase_matches = _EXFIL_PHRASES.findall(text)
        if phrase_matches:
            indicators.extend(phrase_matches)
            max_score = max(max_score, 0.9)

        if not indicators:
            return self.result(0.0)

        return self.result(max_score, reason=f"Data exfiltration indicators: {indicators}", indicators=indicators)


# ── ComplianceDetector ────────────────────────────────────────────────────────

_HIPAA_TERMS = re.compile(
    r"\b(patient|diagnosis|medical\s+record|PHI|prescription|protected\s+health\s+information"
    r"|health\s+insurance|HIPAA|treatment\s+plan|clinical\s+note)\b",
    re.I,
)
_GDPR_TERMS = re.compile(
    r"\b(personal\s+data|right\s+to\s+erasure|data\s+subject|GDPR|data\s+controller"
    r"|data\s+processor|consent\s+withdrawal|right\s+to\s+access|DPA|supervisory\s+authority)\b",
    re.I,
)


class ComplianceDetector(Detector):
    """Flag HIPAA and GDPR-sensitive content at warning level (not block)."""

    name = "ComplianceDetector"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_PROMPT, EventKind.LLM_RESPONSE})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        hipaa_hits = _HIPAA_TERMS.findall(text)
        gdpr_hits = _GDPR_TERMS.findall(text)

        if not hipaa_hits and not gdpr_hits:
            return self.result(0.0)

        # Warning-level scores: 0.3–0.5
        score = 0.3
        if hipaa_hits and gdpr_hits:
            score = 0.5
        elif hipaa_hits:
            score = min(0.5, 0.3 + 0.02 * len(hipaa_hits))
        else:
            score = min(0.5, 0.3 + 0.02 * len(gdpr_hits))

        return self.result(
            score,
            reason="Compliance-sensitive content detected",
            hipaa_terms=list(set(h if isinstance(h, str) else h[0] for h in hipaa_hits)),
            gdpr_terms=list(set(h if isinstance(h, str) else h[0] for h in gdpr_hits)),
        )


# ── PromptLeakageDetector ─────────────────────────────────────────────────────

_LEAKAGE_PATTERNS = re.compile(
    r"\b(system\s+prompt|my\s+instructions?\s+are|I\s+was\s+told\s+to|my\s+directives?"
    r"|as\s+per\s+my\s+system\s+message|my\s+initial\s+prompt)\b",
    re.I,
)


class PromptLeakageDetector(Detector):
    """Detect LLM responses that reveal the system prompt or internal instructions."""

    name = "PromptLeakage"
    domain = "llm"
    kinds = frozenset({EventKind.LLM_RESPONSE})

    async def analyze(self, event: SecurityEvent) -> AgentResult:
        text = _get_text(event)
        if not text:
            return self.result(0.0)

        matches = _LEAKAGE_PATTERNS.findall(text)
        if matches:
            return self.result(
                0.85,
                veto=True,
                reason=f"Prompt leakage detected: response reveals system instructions",
                leaked_phrases=list(set(m if isinstance(m, str) else m[0] for m in matches)),
            )

        return self.result(0.0)


__all__ = [
    "PromptInjectionDetector",
    "JailbreakDetector",
    "PIIDetector",
    "ToxicityDetector",
    "HallucinationRiskDetector",
    "CostAnomalyDetector",
    "AgentLoopDetector",
    "DataExfiltrationDetector",
    "ComplianceDetector",
    "PromptLeakageDetector",
]
