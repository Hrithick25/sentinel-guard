"""Replays fixed requests through the real gateway app and compares to the recorded baseline."""
import subprocess
import sys
from pathlib import Path

HARNESS = Path(__file__).with_name("golden") / "harness.py"


def test_gateway_behaviour_matches_golden_master():
    # Separate process: the gateway builds its DB engine at import time, so it needs its own env.
    r = subprocess.run([sys.executable, str(HARNESS), "check"], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, (r.stdout + r.stderr)[-3000:]
    assert "OK" in r.stdout
