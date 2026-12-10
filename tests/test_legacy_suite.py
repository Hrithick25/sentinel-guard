"""Runs the original 37-check agent script as one pytest test (it is not pytest-style)."""
import asyncio
import importlib.util
from pathlib import Path


def test_legacy_agent_suite_passes():
    path = Path(__file__).with_name("test_all_agents.py")
    spec = importlib.util.spec_from_file_location("legacy_agent_suite", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert asyncio.run(mod.run_all_tests()) is True
