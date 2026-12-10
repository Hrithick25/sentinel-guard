"""Reference detectors (EICAR + web injection signatures) and the `sentinel` CLI."""
from pathlib import Path

import pytest

from sentinel.cli import main
from sentinel.core import EventKind, SecurityEvent
from sentinel.detectors.reference import (
    EICAR_SHA256, EicarDetector, WebAttackDetector, eicar_test_bytes,
)

SRC = Path(__file__).resolve().parents[1] / "sentinel" / "detectors" / "reference.py"


def test_source_never_contains_the_literal_eicar_string():
    # Otherwise Windows Defender & co. would quarantine our own source file.
    assert eicar_test_bytes().decode("ascii") not in SRC.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_eicar_by_content_by_hash_and_clean_file():
    d = EicarDetector()
    by_content = await d.analyze(SecurityEvent(kind=EventKind.FILE, payload={"content_sample": eicar_test_bytes()}))
    by_hash = await d.analyze(SecurityEvent(kind=EventKind.FILE, entities={"sha256": EICAR_SHA256.upper()}))
    clean = await d.analyze(SecurityEvent(kind=EventKind.FILE, payload={"content_sample": b"just text"}))
    assert by_content.veto and by_content.score == 1.0 and by_hash.veto and not clean.flagged
    assert len(EICAR_SHA256) == 64 and len(eicar_test_bytes()) == 68          # the standard 68-byte test file


def web(**payload):
    return SecurityEvent(kind=EventKind.HTTP_REQUEST, payload=payload)


@pytest.mark.asyncio
@pytest.mark.parametrize("payload,family", [
    ({"url": "/p?id=1 UNION SELECT user,pass FROM users"}, "sqli"),
    ({"url": "/p?id=1%2520UNION%2520SELECT%2520x"}, "sqli"),                  # double-encoded
    ({"url": "/p?id=1/**/UNION/**/SELECT/**/x"}, "sqli"),                     # comment-split keyword
    ({"body": "'; DROP TABLE users; --"}, "sqli"),
    ({"body": "<script>alert(document.cookie)</script>"}, "xss"),
    ({"url": "/img?src=x onerror=alert(1)"}, "xss"),
    ({"url": "/download?f=../../../../etc/passwd"}, "path_traversal"),
    ({"url": "/ping?host=8.8.8.8;cat /etc/hosts"}, "cmd_injection"),
    ({"url": "/", "headers": {"User-Agent": "sqlmap/1.7"}}, "scanner"),
])
async def test_web_attacks_are_flagged(payload, family):
    r = await WebAttackDetector().analyze(web(**payload))
    assert r.score >= 0.5 and family in r.metadata["categories"], (payload, r)


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [
    {"url": "/products?id=42&sort=price"},
    {"url": "/search?q=O'Brien"},
    {"url": "/search?q=select a seat at union station"},
    {"body": '{"name": "Alice", "note": "meet at 5 and bring 2 items"}'},
    {"url": "/docs/how-to-use-sql-select-statements"},
    {"headers": {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}},
])
async def test_ordinary_traffic_is_not_flagged(payload):
    assert (await WebAttackDetector().analyze(web(**payload))).score == 0.0, payload


def test_cli_version_selftest_and_help(capsys):
    from sentinel import __version__
    assert main(["version"]) == 0 and capsys.readouterr().out.strip() == __version__
    assert main(["selftest"]) == 0
    out = capsys.readouterr().out
    assert "All checks passed." in out and "audit chain: intact" in out and "FAIL" not in out
    assert main([]) == 0 and "usage" in capsys.readouterr().out.lower()
