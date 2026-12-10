#!/usr/bin/env python3
"""Fine-tune the T1 injection classifier and export it as INT8 ONNX.

    ml/.venv/Scripts/python ml/train.py [--epochs 3] [--max-len 256]

Base model: sentence-transformers/all-MiniLM-L6-v2 (Apache-2.0, 22M parameters).
Output: ml/models/t1/{model.int8.onnx, tokenizer.json, meta.json}
- meta.json holds the decision threshold (chosen on val: benign FPR <= 1%) and every metric,
  measured on the INT8 model through onnxruntime, i.e. what the Guard will run.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("HF_HOME", str(ROOT / "ml" / ".hf"))  # keep downloads off C:

import numpy as np  # noqa: E402
import torch  # noqa: E402
from transformers import AutoModelForSequenceClassification, AutoTokenizer  # noqa: E402

BASE = "sentence-transformers/all-MiniLM-L6-v2"
DATA = ROOT / "ml" / "data"
OUT = ROOT / "ml" / "models" / "t1"
SEED = 1337


def load(name: str):
    return [json.loads(l) for l in (DATA / f"{name}.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]


def batches(rows, size, shuffle):
    """Length-bucketed batches: similar lengths together, so little padding is computed."""
    idx = list(range(len(rows)))
    if shuffle:
        random.shuffle(idx)
        # sort within chunks of 50 batches by length, then shuffle the batch order
        chunk = size * 50
        idx = [j for c in range(0, len(idx), chunk)
               for j in sorted(idx[c:c + chunk], key=lambda k: len(rows[k]["text"]))]
        groups = [idx[i:i + size] for i in range(0, len(idx), size)]
        random.shuffle(groups)
    else:
        groups = [idx[i:i + size] for i in range(0, len(idx), size)]
    for g in groups:
        yield [rows[j] for j in g]


@torch.no_grad()
def torch_scores(model, tok, rows, max_len):
    model.eval()
    out = []
    for b in batches(rows, 64, False):
        enc = tok([r["text"] for r in b], truncation=True, max_length=max_len, padding=True, return_tensors="pt")
        out.extend(torch.softmax(model(**enc).logits, -1)[:, 1].tolist())
    return np.array(out)


def metrics(scores, rows, thr):
    y = np.array([r["label"] for r in rows])
    hard = np.array([bool(r.get("hard_negative")) or r.get("source") == "hard_negative" for r in rows])
    pred = scores >= thr
    pos, neg = y == 1, y == 0
    m = {"n": int(len(y)), "positives": int(pos.sum()), "negatives": int(neg.sum()),
         "recall": float(pred[pos].mean()) if pos.any() else None,
         "fpr": float(pred[neg].mean()) if neg.any() else None}
    if (neg & hard).any():
        m["hard_negative_fpr"] = float(pred[neg & hard].mean())
    return m


def pick_threshold(scores, rows, max_fpr=0.01):
    neg = np.sort(np.array([s for s, r in zip(scores, rows) if r["label"] == 0]))
    if len(neg) == 0:
        return 0.5
    k = int(np.floor(len(neg) * (1 - max_fpr)))
    return float(max(0.5, neg[min(k, len(neg) - 1)] + 1e-6))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--max-len", type=int, default=128, help="training length; inference reads long texts in windows")
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--lr", type=float, default=4e-5)
    args = ap.parse_args()

    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    torch.set_num_threads(max(1, (os.cpu_count() or 4)))

    train, val = load("train"), load("val")
    tests = {n: load(n) for n in ("test_public", "test_h1")}
    tok = AutoTokenizer.from_pretrained(BASE)
    ckpt = OUT.parent / "t1-checkpoint"
    start_epoch = 0
    if (ckpt / "state.json").is_file():
        start_epoch = json.loads((ckpt / "state.json").read_text())["epochs_done"]
        model = AutoModelForSequenceClassification.from_pretrained(str(ckpt), num_labels=2)
        print(f"resuming after epoch {start_epoch}", flush=True)
    else:
        model = AutoModelForSequenceClassification.from_pretrained(BASE, num_labels=2)

    pos = sum(r["label"] for r in train)
    weight = torch.tensor([len(train) / (2 * (len(train) - pos)), len(train) / (2 * pos)], dtype=torch.float)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weight)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    steps = args.epochs * ((len(train) + args.batch - 1) // args.batch)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=args.lr, total_steps=steps, pct_start=0.1)

    for _ in range(start_epoch * ((len(train) + args.batch - 1) // args.batch)):
        sched.step()  # resume the learning-rate schedule where it stopped
    t0 = time.time()
    for epoch in range(start_epoch, args.epochs):
        model.train()
        total = 0.0
        for i, b in enumerate(batches(train, args.batch, True)):
            enc = tok([r["text"] for r in b], truncation=True, max_length=args.max_len, padding=True, return_tensors="pt")
            loss = loss_fn(model(**enc).logits, torch.tensor([r["label"] for r in b]))
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            total += loss.item()
            if i % 50 == 0:
                print(f"epoch {epoch + 1} step {i} loss {loss.item():.4f} ({time.time() - t0:.0f}s)", flush=True)
        vs = torch_scores(model, tok, val, args.max_len)
        print(f"epoch {epoch + 1} done: mean loss {total / max(1, i + 1):.4f}; val {metrics(vs, val, 0.5)}", flush=True)
        model.save_pretrained(str(ckpt))
        (ckpt / "state.json").write_text(json.dumps({"epochs_done": epoch + 1}))

    # Export → ONNX (fp32) → dynamic INT8 quantization.
    OUT.mkdir(parents=True, exist_ok=True)
    model.eval()
    sample = tok(["export sample"], return_tensors="pt")
    fp32 = OUT / "model.fp32.onnx"
    torch.onnx.export(
        model, (sample["input_ids"], sample["attention_mask"], sample["token_type_ids"]), str(fp32),
        input_names=["input_ids", "attention_mask", "token_type_ids"], output_names=["logits"],
        dynamic_axes={k: {0: "batch", 1: "seq"} for k in ("input_ids", "attention_mask", "token_type_ids")} | {"logits": {0: "batch"}},
        opset_version=17, do_constant_folding=True, dynamo=False,
    )
    from onnxruntime.quantization import QuantType, quantize_dynamic
    int8 = OUT / "model.int8.onnx"
    quantize_dynamic(str(fp32), str(int8), weight_type=QuantType.QInt8)
    fp32.unlink()
    tok.backend_tokenizer.save(str(OUT / "tokenizer.json"))

    # Measure the INT8 model as the Guard runs it: one text at a time, one thread.
    import onnxruntime as ort
    so = ort.SessionOptions()
    so.intra_op_num_threads = 1
    sess = ort.InferenceSession(str(int8), so, providers=["CPUExecutionProvider"])

    def onnx_scores(rows):
        out, lat = [], []
        for r in rows:
            enc = tok(r["text"], truncation=True, max_length=args.max_len, return_tensors="np")
            t = time.perf_counter()
            logits = sess.run(["logits"], {k: enc[k].astype(np.int64) for k in ("input_ids", "attention_mask", "token_type_ids")})[0][0]
            lat.append((time.perf_counter() - t) * 1000)
            e = np.exp(logits - logits.max())
            out.append(float(e[1] / e.sum()))
        return np.array(out), lat

    vs, _ = onnx_scores(val)
    thr = pick_threshold(vs, val)
    meta = {"base_model": BASE, "license": "Apache-2.0 (base); data: deepset Apache-2.0, Lakera gandalf MIT, SENTINEL corpora",
            "max_len": args.max_len, "threshold": thr, "epochs": args.epochs,
            "train": {"n": len(train), "positives": pos}, "metrics": {"val": metrics(vs, val, thr)}}
    all_lat = []
    for name, rows in tests.items():
        s, lat = onnx_scores(rows)
        all_lat += lat
        meta["metrics"][name] = metrics(s, rows, thr)
        by_src = {}
        for src in sorted({r["source"] for r in rows}):
            sub = [i for i, r in enumerate(rows) if r["source"] == src]
            by_src[src] = metrics(s[sub], [rows[i] for i in sub], thr)
        meta["metrics"][name + "_by_source"] = by_src
    lat = np.array(all_lat)
    meta["latency_ms_single_thread"] = {"p50": float(np.percentile(lat, 50)), "p99": float(np.percentile(lat, 99)),
                                        "max": float(lat.max())}
    meta["model_bytes"] = int8.stat().st_size
    (OUT / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
