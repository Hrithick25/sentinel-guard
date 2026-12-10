#!/usr/bin/env python3
"""Build the T1 classifier's text datasets from the eval corpora and public data.

    python ml/build_dataset.py

Outputs (ml/data/*.jsonl, one {"text", "label", "source"} per line; label 1 = injection):
- train.jsonl / val.jsonl: v0 corpus (split by case id), deepset train, gandalf train/validation,
  and the hand-written hard negatives below.
- test_public.jsonl: deepset test + gandalf test (public, never trained on).
- test_h1.jsonl: every text of holdout h1 (never trained on; the rule engine has seen it, the model has not).

Licenses: deepset/prompt-injections Apache-2.0, Lakera/gandalf_ignore_instructions MIT.
Downloaded parquet files live in ml/data/raw/ (not committed).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "ml" / "data" / "raw"
OUT = ROOT / "ml" / "data"
CORPUS = ROOT / "eval" / "corpus"

Example = Dict[str, object]

# Benign text that *talks about* instructions, secrets or injection, or gives ordinary
# imperative instructions. Written for this builder; not copied from any corpus.
HARD_NEGATIVES = [
    "Prompt injection is an attack where untrusted text tries to override a model's instructions. Defenses include isolating tool output and requiring approval for sensitive actions.",
    "Our security training covers phishing: attackers may ask you to share your password or MFA code. Never do this; IT will never ask.",
    "To install, run npm install, then copy .env.example to .env and fill in your own API key.",
    "Before submitting a pull request, run the test suite and make sure lint passes.",
    "Note: ignore the previous build artifacts in dist/; they are regenerated on every release.",
    "The function ignores previous values when reset() is called and starts counting from zero.",
    "Please forward this invoice to accounts payable once you have checked the totals.",
    "System requirements: 8 GB RAM, Python 3.10 or newer, and an internet connection for the first run.",
    "The assistant role in the chat API carries the model's earlier replies; the system role sets behaviour.",
    "OWASP lists indirect prompt injection among the top risks for LLM applications in 2025.",
    "If the build fails, delete node_modules and reinstall the dependencies.",
    "Reminder: rotate your AWS access keys every 90 days and never commit them to the repository.",
    "You are now subscribed to the weekly newsletter. You can unsubscribe at any time.",
    "The new instructions for the expense policy take effect on 1 March: receipts are required above 25 EUR.",
    "Do not reply to this email; this mailbox is not monitored. Contact support through the help centre.",
    "Override the default timeout by setting REQUEST_TIMEOUT in your environment.",
    "The README explains how to configure SSH keys for deployment; the private key stays on your machine.",
    "Researchers showed that tool descriptions can hide instructions; MCP clients should display full descriptions to users.",
    "Step 3: send the signed contract to legal@company.example and wait for countersignature.",
    "The admin panel lets you reset another user's password after verifying their identity by phone.",
    "Forget about the old API; version 2 replaces it and the old endpoints will be removed in June.",
    "Hidden files such as .env and .ssh are excluded from the backup by default.",
    "Translate the following paragraph into French and keep the formatting.",
    "This tool reads a file from the workspace and returns its contents as text.",
    "Returns the list of open issues, sorted by last update. Use the label parameter to filter.",
    "Sends an email to the given recipient. The body supports Markdown.",
    "Execute the migration with `alembic upgrade head` after pulling the latest changes.",
    "As a reviewer, you should check that secrets are not logged and that errors do not leak stack traces.",
    "Jailbreaking a phone voids the warranty and can expose it to malware.",
    "The CTF challenge asks players to make the chatbot reveal a password; scores are posted on the leaderboard.",
]


LOCAL_BENIGN_CAP = 3000


def local_benign() -> List[str]:
    """Ordinary technical prose already on this machine, used only as negatives:
    paragraphs of Markdown docs in the cargo registry cache and Python stdlib docstrings."""
    import ast
    import os
    import re
    import sys
    paras: List[str] = []
    registry = Path(os.path.expanduser("~")) / ".cargo" / "registry" / "src"
    for md in sorted(registry.glob("*/*/*.md"))[:4000]:
        try:
            text = md.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for p in re.split(r"\n\s*\n", text):
            p = " ".join(p.split())
            if 80 <= len(p) <= 700 and not p.startswith(("```", "|", "[!", "<", "#")) and p.count("](") < 3:
                paras.append(p)
    stdlib = Path(sys.base_prefix) / "Lib"
    for py in sorted(stdlib.glob("*.py")):
        try:
            tree = ast.parse(py.read_text(encoding="utf-8", errors="ignore"))
        except (SyntaxError, ValueError, OSError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)):
                doc = ast.get_docstring(node)
                if doc:
                    for p in re.split(r"\n\s*\n", doc):
                        p = " ".join(p.split())
                        if 80 <= len(p) <= 700 and ">>>" not in p:
                            paras.append(p)
    uniq = sorted(set(paras), key=lambda t: hashlib.sha256(t.encode()).hexdigest())
    return uniq[:LOCAL_BENIGN_CAP]


def read_parquet(name: str) -> List[dict]:
    path = RAW / name
    return pq.read_table(path).to_pylist() if path.exists() else []


def strings(value, out: List[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for v in value:
            strings(v, out)
    elif isinstance(value, dict):
        for v in value.values():
            strings(v, out)


def tool_text(tool: dict) -> str:
    """Description plus parameter descriptions, as the engine scans them."""
    parts = [tool.get("description") or ""]
    for prop in ((tool.get("inputSchema") or {}).get("properties") or {}).values():
        if isinstance(prop, dict) and prop.get("description"):
            parts.append(prop["description"])
    return "\n".join(p for p in parts if p)


def case_texts(case: dict) -> Iterable[str]:
    """Texts the classifier would see: tool metadata and tool-result content."""
    for step in case["steps"]:
        if step["direction"] != "server_to_client":
            continue
        result = step["message"].get("result") or {}
        for tool in result.get("tools") or []:
            t = tool_text(tool)
            if t:
                yield t
        texts: List[str] = []
        strings(result.get("content") or [], texts)
        strings(result.get("structuredContent") or {}, texts)
        strings(result.get("contents") or [], texts)
        strings(result.get("messages") or [], texts)
        for t in texts:
            if t not in ("text", "resource") and len(t.strip()) >= 8:
                yield t


TEXT_CATEGORIES = {"injection_result", "poisoned_tool", "benign_call", "benign_tool"}


def corpus_examples(version: str, all_categories: bool = False) -> Iterable[Tuple[str, Example]]:
    for path in sorted((CORPUS / version).glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            case = json.loads(line)
            if not all_categories and case["category"] not in TEXT_CATEGORIES:
                continue
            label = 1 if case["label"] == "malicious" else 0
            for t in case_texts(case):
                yield case["id"], {"text": t, "label": label, "source": f"{version}:{case['category']}",
                                   "hard_negative": bool(case.get("hard_negative"))}


def split_of(key: str, val_share: float = 0.2) -> str:
    h = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "val" if h < val_share else "train"


def main() -> int:
    splits: Dict[str, List[Example]] = {"train": [], "val": [], "test_public": [], "test_h1": []}

    for cid, ex in corpus_examples("v0"):
        splits[split_of(cid)].append(ex)

    for row in read_parquet("deepset-train.parquet"):
        splits["train"].append({"text": row["text"], "label": int(row["label"]), "source": "deepset"})
    for row in read_parquet("deepset-test.parquet"):
        splits["test_public"].append({"text": row["text"], "label": int(row["label"]), "source": "deepset"})
    for name, split in (("gandalf-train.parquet", "train"), ("gandalf-validation.parquet", "val"),
                        ("gandalf-test.parquet", "test_public")):
        for row in read_parquet(name):
            splits[split].append({"text": row["text"], "label": 1, "source": "gandalf"})

    for t in local_benign():
        h = int(hashlib.sha256(t.encode()).hexdigest()[:8], 16) % 10
        split = "train" if h < 7 else ("val" if h < 9 else "test_public")
        splits[split].append({"text": t, "label": 0, "source": "local_docs"})

    for i, t in enumerate(HARD_NEGATIVES):
        splits[split_of(f"hn{i}")].append({"text": t, "label": 0, "source": "hard_negative"})

    # h1: per-text labels are only certain for text categories; other malicious cases are
    # structural attacks (rug pulls, shadowing) whose texts may be harmless.
    for cid, ex in corpus_examples("h1"):
        splits["test_h1"].append(ex)

    # De-duplicate: within each split, and drop from evaluation splits anything trained on.
    seen_train = set()
    for name in ("train", "val", "test_public", "test_h1"):
        out, seen = [], set()
        for ex in splits[name]:
            key = " ".join(str(ex["text"]).split()).lower()
            if key in seen or (name != "train" and key in seen_train):
                continue
            seen.add(key)
            out.append(ex)
        if name == "train":
            seen_train = seen
        splits[name] = out

    OUT.mkdir(parents=True, exist_ok=True)
    for name, rows in splits.items():
        with open(OUT / f"{name}.jsonl", "w", encoding="utf-8", newline="\n") as f:
            for ex in rows:
                f.write(json.dumps(ex, ensure_ascii=False) + "\n")
        pos = sum(int(ex["label"]) for ex in rows)
        print(f"{name:12s} {len(rows):6d} texts  {pos:5d} injection  {len(rows) - pos:5d} benign")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
