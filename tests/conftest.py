"""pytest configuration for the SENTINEL test-suite."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# test_all_agents.py is the original standalone script (python tests/test_all_agents.py): its
# functions take a custom `results` object, not pytest fixtures. It is executed as a whole by
# tests/test_legacy_suite.py instead of being collected function-by-function.
collect_ignore = ["test_all_agents.py", "golden"]

# Keep every test hermetic: no Redis/Kafka/OpenAI, never a real .env.
os.environ.setdefault("REDIS_URL", "")
os.environ.setdefault("KAFKA_BOOTSTRAP_SERVERS", "")
os.environ.setdefault("OPENAI_API_KEY", "")
