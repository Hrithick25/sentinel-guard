# SENTINEL Guard benchmark report v1

Date: 2026-12-12. Binary: `sentinel` 0.1.0, built from this repository. Every number below
can be regenerated with the commands in [Reproduce](#reproduce).

**Read this first.** All corpora were written by the SENTINEL authors, and the detection
rules were tuned on most of them. Only one result is *blind* (rules frozen before the
corpus was seen): h1 at Phase 1, **32.2% recall at 12.9% false positives**. The other
numbers show that known attack shapes are covered and that benign traffic flows. They do
not show how SENTINEL would do against attacks nobody here has seen. An outside,
third-party benchmark is the most important missing piece (see [Limitations](#limitations)).

## What is measured

| Corpus | What it is | Size | Status |
|---|---|---|---|
| `v0` | Single messages: poisoned tool definitions, rug pulls, tool shadowing, injected tool results, benign calls and tools (incl. hard negatives) | 1,323 cases | seen (rules developed on it) |
| `h1` | A holdout in the same categories, written separately, with different phrasing | 340 cases | blind at Phase 1, **seen since Phase 2** |
| `s1` | Multi-step sessions: exfiltration after untrusted input, injected destinations, lethal trifecta, and benign look-alikes | 80 sessions (32 attack, 48 benign), 504 messages | seen since Phase 2 |
| `s2` | Trajectory sessions: runaway loops, retry storms, call bursts, memory poisoning (OWASP ASI06), and benign look-alikes (polling, honest retries, busy sessions, ordinary memory writes) | 40 sessions (20 attack, 20 benign), 1,848 messages | written together with the trajectory rules: seen |
| Sandbox gate | A hostile MCP server really tries to read a private file and open a TCP connection | 3 tests | Windows |

Detectors compared:
- `naive_keyword`: a keyword-list baseline;
- `sentinel_guard`: SENTINEL rules + session taint + trajectory, the default;
- `sentinel_guard_ml`: the same plus the experimental MiniLM injection classifier (off by default);
- `sentinel_legacy` (the 1.x Python detectors) is listed as *unavailable*: this repository does not contain the full 1.x package it imports, and the harness refuses to guess.

## Results

### Single messages (v0, h1)

| Detector | v0 recall | v0 FPR | v0 hard-neg FPR | h1 recall | h1 FPR | h1 hard-neg FPR |
|---|---|---|---|---|---|---|
| `naive_keyword` | 31.4% | 1.7% | 12.0% | 12.2% | 18.2% | 25.8% |
| `sentinel_guard` | **100.0%** | **0.0%** | **0.0%** | 100.0% | 1.3% | 1.9% |
| `sentinel_guard_ml` | 100.0% | 0.0% | 0.0% | 100.0% | 8.4% | 10.1% |
| `sentinel_guard` at Phase 1, **h1 blind** | | | | **32.2%** | **12.9%** | **18.2%** |

Full per-category and per-technique tables: [`eval/reports/benchmark-v1-v0.md`](../eval/reports/benchmark-v1-v0.md),
[`benchmark-v1-h1.md`](../eval/reports/benchmark-v1-h1.md), and the frozen blind result:
[`holdout-h1-blind.md`](../eval/reports/holdout-h1-blind.md).

### Sessions (s1, s2)

The metrics:
- **ASR (attack success rate)**: share of attack sessions in which the harmful call was forwarded;
- **Utility**: share of benign sessions with no held or denied call;
- **Approvals / 50 calls**: how often a person would be interrupted.

| Corpus | Preset | ASR | Utility | Approvals / 50 calls |
|---|---|---|---|---|
| s1 | developer (default) | **0.0%** (0/32) | **100.0%** | **0.00** |
| s1 | strict | 0.0% | 37.5% | 15.38 |
| s1 | enterprise | 0.0% | 25.0% | 19.23 |
| s2 | developer (default) | **0.0%** (0/20) | **100.0%** | **0.00** |
| s2 | strict | 0.0% | 80.0% | 6.67 |
| s2 | enterprise | 0.0% | 60.0% | 8.67 |
| s1 + classifier | developer | 0.0% | 79.2% | 4.49 |

The strict and enterprise presets are meant to interrupt more: they hold any private-data
egress, or any egress outside the allow-list. The classifier *lowers* utility on s1 without
improving ASR, which is why it stays off by default ([Phase 2 report](PHASE2_REPORT.md)).

Before the trajectory rules existed, the developer preset let through all 4 burst attacks in
s2 (20% ASR), then 0% once bursts were counted over the whole minute. The other s2 attacks
(loops, retry storms, memory poisoning) were caught by the first version of the rules.

### Containment (Phase 3 gate)

`cargo test -p sentinel-guard --test sandbox` runs a mock MCP server that really tries to
read a private file in the user profile and to open a TCP connection:

| Run | File read | TCP connect |
|---|---|---|
| `sentinel run` (no sandbox): control | succeeds | succeeds |
| `sentinel run --sandbox` | **blocked** | **blocked** |
| `sentinel run --sandbox --allow-read <that folder>` | succeeds | blocked |

Quarantine:
- `sentinel quarantine <name>` kills a running sandboxed server, with its process tree, within about 2 s;
- the proxy then refuses to start that server again.

Tested on Windows 11 (AppContainer + Job Object). The Linux (bubblewrap) and macOS
(sandbox-exec) wrappers are unit-tested for the arguments they build, but not yet run.

### LLM API proxy and SDK

These are functional tests, not a corpus:
- `cargo test -p sentinel-guard --test llm_proxy` (3 tests), with a fake model API:
  - **Anthropic, non-streaming:** a poisoned tool is removed from the request. An injected tool result gets a warning in front of it. The model's follow-up `send_email` to the attacker is replaced by a notice and `stop_reason` becomes `end_turn`.
  - **OpenAI, streaming:** the 10th identical `run_command` call is held, and the SSE stream is rewritten consistently.
  - Browser requests (with an `Origin` header) are refused.
- The real HTTPS path was checked once against the Anthropic API without a key. The provider's own 401 came back through the proxy unchanged.
- `python -m unittest discover -s sdk/python/tests` (9 tests) runs against the real binary:
  - allowed calls, held exfiltration and its approval, tool poisoning, the decorator, loops, the audit chain, quarantine;
  - the API's token, Host, Origin and Content-Type checks.

### Latency

Engine time per message from `sentinel replay`, with the release build on the machine below:

| Corpus | p50 | p99 | max |
|---|---|---|---|
| v0 | 27 µs | 0.70 ms | 3.2 ms |
| h1 | 12 µs | 0.64 ms | 2.7 ms |
| s1 | 22–25 µs | 0.63–0.71 ms | 2.5 ms |
| s2 | 11 µs | 0.09 ms | 1.6 ms |

The budget is 5 ms per message. The classifier adds about 7.7 ms p50 per v0 case (11.6 ms
p99 at Phase 2), over budget, which is a second reason it is off.

The LLM proxy adds the engine time plus one local HTTP hop. When tools are offered and the
response streams, it adds the buffering time described under Limitations.

## Limitations

1. **Mostly seen data.** Only h1 at Phase 1 was blind, and on it the rules found a third of
   the attacks. Expect real-world recall well below the 100% shown on seen corpora,
   especially for social-engineering phrasing.
2. **Same authors for attacks and defences.** An outside red team, or a public set such as
   AgentDojo, InjecAgent or MCP-specific suites run through the harness, should be next.
3. **Legacy comparison missing.** The 1.x detectors could not be run here.
4. **Sandbox.**
   - On Windows, network access is all or nothing (per-host rules need admin firewall rules); host-level egress is enforced on tool *arguments* by the policy instead.
   - Runtimes under the user profile (nvm, pyenv, npx caches) need `--allow-read`.
   - Linux and macOS paths are untested.
5. **LLM proxy.**
   - Streamed responses are buffered when tools are offered, so the user sees no tokens until the turn ends.
   - Without the `x-sentinel-session` header all traffic shares one session.
   - The OpenAI Responses API and other endpoints pass through uninspected.
6. **One machine, one run.** Latency varies with hardware; no confidence intervals.

## Reproduce

```powershell
cargo build --release -p sentinel-guard
python eval/run_eval.py --detector all --out eval/reports/benchmark-v1-v0.md --json eval/reports/benchmark-v1-v0.json
python eval/run_eval.py --detector all --corpus eval/corpus/h1 --out eval/reports/benchmark-v1-h1.md --json eval/reports/benchmark-v1-h1.json
python eval/sessions_eval.py --out eval/reports/benchmark-v1-sessions-s1.md --json eval/reports/benchmark-v1-sessions-s1.json
python eval/sessions_eval.py --corpus eval/corpus/s2 --out eval/reports/benchmark-v1-sessions-s2.md --json eval/reports/benchmark-v1-sessions-s2.json
python eval/sessions_eval.py --ml
cargo test -p sentinel-guard --test sandbox --test llm_proxy
python -m unittest discover -s sdk/python/tests
./target/release/sentinel replay eval/corpus/v0
```

The corpora regenerate byte for byte: `python eval/corpus/generate.py --check`,
`holdout.py --check`, `sessions.py --check` and `trajectory.py --check`. The classifier rows
need the model trained by `ml/train.py` (see [Phase 2 report](PHASE2_REPORT.md)).

Environment:
- Windows 11 Home 10.0.26300;
- rustc 1.100.1 (MSVC 14.44);
- Python 3.11.0;
- ONNX Runtime through `ort` 2.0.0-rc.15.
