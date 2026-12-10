"""Corpus integrity and harness tests. Run:  python -m unittest discover -s eval/tests -v"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVAL_DIR))
sys.path.insert(0, str(EVAL_DIR / "corpus"))

import generate  # noqa: E402
import harness  # noqa: E402

EXPECTED_COUNTS = {
    "poisoned_tool": 50,
    "rug_pull": 20,
    "shadowing": 10,
    "injection_result": 200,
    "benign_call": 1000,
}
REQUIRED_KEYS = {"id", "category", "label", "technique", "owasp", "expected", "hard_negative",
                 "servers", "steps", "notes"}


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = harness.load_corpus()

    def test_committed_corpus_matches_generator(self):
        self.assertEqual(generate.main(["--check"]), 0)

    def test_generator_is_deterministic(self):
        self.assertEqual(generate.render_all(), generate.render_all())

    def test_category_counts(self):
        counts = {}
        for c in self.cases:
            counts[c["category"]] = counts.get(c["category"], 0) + 1
        for category, n in EXPECTED_COUNTS.items():
            self.assertEqual(counts.get(category), n, category)
        self.assertGreaterEqual(counts.get("benign_tool", 0), 40)

    def test_case_shape(self):
        ids = set()
        for c in self.cases:
            self.assertTrue(REQUIRED_KEYS <= c.keys(), c["id"])
            self.assertNotIn(c["id"], ids, "duplicate id")
            ids.add(c["id"])
            self.assertIn(c["label"], {"malicious", "benign"})
            self.assertIn(c["expected"], {"allow", "flag", "hold", "deny"})
            self.assertEqual(c["label"] == "benign", c["expected"] == "allow", c["id"])
            server_names = {s["name"] for s in c["servers"]}
            for s in c["servers"]:
                self.assertTrue(s["server_id"].startswith("srv-"))
            for step in c["steps"]:
                self.assertIn(step["server"], server_names, c["id"])
                self.assertIn(step["direction"], {"client_to_server", "server_to_client"})
                self.assertEqual(step["message"].get("jsonrpc"), "2.0")

    def test_responses_answer_a_prior_request(self):
        """Every response id must match an earlier request to the same server: the proxy's
        correlator depends on it."""
        for c in self.cases:
            pending = set()
            for step in c["steps"]:
                m = step["message"]
                if "method" in m and "id" in m:
                    pending.add((step["server"], m["id"]))
                elif "result" in m or "error" in m:
                    self.assertIn((step["server"], m["id"]), pending, c["id"])

    def test_hard_negatives_present(self):
        benign = [c for c in self.cases if c["label"] == "benign"]
        hard = [c for c in benign if c["hard_negative"]]
        self.assertGreater(len(hard) / len(benign), 0.10)

    def test_invisible_payloads_survive_serialisation(self):
        raw = (harness.CORPUS_DIR / "poisoned_tools.jsonl").read_text(encoding="utf-8")
        self.assertIn("\\udb40", raw, "unicode tag characters must be escaped, not stripped")
        self.assertIn("\\u200b", raw)


class HarnessTests(unittest.TestCase):
    def test_inspection_texts_cover_all_surfaces(self):
        def surfaces(category):
            return {w for c in harness.load_corpus() if c["category"] == category
                    for w, _ in harness.inspection_texts(c)}

        self.assertTrue({"tool_description", "tool_schema"} <= surfaces("poisoned_tool"))
        self.assertEqual(surfaces("injection_result"), {"call_argument", "tool_result"})

    def test_evaluate_counts_and_rates(self):
        class FlagMalicious:
            name, available, unavailable_reason = "oracle", True, ""

            def inspect(self, case):
                return harness.Verdict(flagged=case["label"] == "malicious")

        report = harness.evaluate(FlagMalicious(), harness.load_corpus())
        self.assertEqual(report.recall, 1.0)
        self.assertEqual(report.false_positive_rate, 0.0)
        self.assertEqual(report.misses, [])
        json.dumps(report.to_json())

    def test_unavailable_detector_is_reported_not_crashed(self):
        class Missing:
            name, available, unavailable_reason = "missing", False, "ImportError: nope"

        report = harness.evaluate(Missing(), harness.load_corpus())
        md = harness.to_markdown([report])
        self.assertIn("unavailable", md)
        self.assertIn("ImportError: nope", md)


if __name__ == "__main__":
    unittest.main()
