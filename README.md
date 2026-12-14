# SENTINEL

Runtime security for AI agents: an MCP-aware guard that catches tool poisoning, rug pulls,
cross-server shadowing, indirect prompt injection and data exfiltration before they cause damage.

> **Status: Phase 3 of the 2.0 rebuild.** Phase 3 added:
> - trajectory analytics;
> - a local web console with an HTTP API and a Python SDK;
> - an LLM API proxy;
> - a sandbox manager with quarantine;
> - benchmark v1.
>
> Where to read more:
> - **Start here:** [`docs/PLATFORM_OVERVIEW.md`](docs/PLATFORM_OVERVIEW.md): brief, architecture, components, use cases, market.
> - **Results:** [`docs/BENCHMARK_V1.md`](docs/BENCHMARK_V1.md), including its main caveat: the only blind test found 32% of attacks.
> - **Plan:** [`docs/UPGRADE_PLAN_STANDALONE.md`](docs/UPGRADE_PLAN_STANDALONE.md).
> - **Phase reports:** [`PHASE1_REPORT.md`](docs/PHASE1_REPORT.md), [`PHASE2_REPORT.md`](docs/PHASE2_REPORT.md).
> The 1.x Python package (`sentinel/`) is frozen; see [`docs/BASELINE_REVIEW.md`](docs/BASELINE_REVIEW.md).

## What the Guard does

`sentinel` sits between an MCP client (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf)
and each local MCP server, and inspects every JSON-RPC message in both directions:

| Traffic | What happens |
|---|---|
| `tools/list` | Poisoned tool descriptions and schemas, look-alike or colliding tool names and descriptions that steer another server's tools are **removed** from the list. Every accepted tool is pinned (SHA-256 of its canonical definition); a later change is **held** until you approve it (rug pull). |
| `tools/call` | Pipe-to-shell, reverse shells and cloud-metadata SSRF are **denied**; secrets in arguments, `rm -rf ~`, force pushes, secret paths, path traversal and private-network URLs are **held** for approval. The client receives a JSON-RPC error explaining why. |
| Tool results, resources, prompts, sampling | Indirect prompt injection (including hidden, encoded, homoglyph and multilingual forms) is **flagged**. The result is delivered, but the session remembers what came in: untrusted content, private data, credentials, and the addresses untrusted content named. |
| Calls that can send data out | **Session taint** (the "lethal trifecta"): a credential seen earlier is **denied** from leaving; a call after a detected injection, a call carrying private data while untrusted content is in the session, or a send to an address that untrusted content asked for is **held**. This catches injections the scanner misses, because it watches where data goes, not how the request was worded. |

| The whole session | **Trajectory**:
- the same call repeated (loop) and calls to a tool that keeps failing (retry storm) are flagged, then held;
- bursts faster than a supervised agent are held;
- instruction-shaped writes to long-term memory, or any memory write after an injection (OWASP ASI06), are held;
- argument names a tool never used before are flagged. |

Every decision is written to a tamper-evident audit log (HMAC hash chain).

The same engine is available three ways:
- **MCP:** `sentinel run` wraps each stdio server; `--sandbox` contains it.
- **Model APIs:** `sentinel llm-proxy` checks tool calls in Anthropic and OpenAI responses.
- **Your own code:** the Python SDK in [`sdk/python`](sdk/python) talks to the local API that `sentinel ui` serves.

## Use

```
cargo build --release -p sentinel-guard          # → target/release/sentinel(.exe)

sentinel scan                    # audit MCP client configs: unprotected servers, unpinned packages, plaintext secrets
sentinel install                 # show which servers would be wrapped (dry run)
sentinel install --apply         # wrap them (a backup of each config is kept); restart the client
sentinel pending                 # held calls and changed tools waiting for you
sentinel approve <id>            # allow that exact call, or accept that tool change
sentinel ui                      # web console + HTTP API on 127.0.0.1:47615 (token in the printed address)
sentinel policy --preset strict  # developer (default), strict or enterprise
sentinel policy --mode shadow    # decide and log, block nothing (try it out first)
sentinel policy --allow-host "*.internal.example"   # hosts calls may always reach
sentinel log --limit 50          # recent audit records
sentinel verify                  # check the audit log's hash chain
sentinel uninstall --apply       # put the configs back

# Containment
sentinel run --name fs --sandbox --allow-write C:\work -- npx -y @modelcontextprotocol/server-filesystem C:\work
#   --allow-net: internet; --allow-lan: home/office networks (Windows; Linux/macOS: either = all)
#   grants end with the run (Windows: per-run AppContainer, revoked on exit)
sentinel quarantine weather      # kill it now, never start it again
sentinel release weather

# Model APIs
sentinel llm-proxy               # then ANTHROPIC_BASE_URL=http://127.0.0.1:47616
                                 # or   OPENAI_BASE_URL=http://127.0.0.1:47616/v1
```

From Python (see [`sdk/python/README.md`](sdk/python/README.md)):

```python
from sentinel_guard import Client
session = Client().session("my-agent")

@session.guard
def send_email(to: str, body: str) -> str: ...
```

`sentinel ui` is the local console:
- **Overview:** decisions and top rules;
- **Approvals:** held calls and changed tools, with the reasons;
- **Activity:** the audit log, with its hash chain verified;
- **Servers:** every MCP server in your client configs, with scan issues and quarantine;
- **Sessions:** taint and tool counts;
- **Policy:** editable.

![Console overview](docs/img/console-overview.png)
![Approvals](docs/img/console-approvals.png)
![Servers](docs/img/console-servers.png)

`install`, `uninstall` and `scan` accept `--config <file>` to work on one file only. State lives
in `$SENTINEL_HOME`, else `%LOCALAPPDATA%\Sentinel`, `~/Library/Application Support/Sentinel` or
`$XDG_DATA_HOME/sentinel`.

## Repository layout

| Path | What | Status |
|---|---|---|
| `crates/sentinel-proto` | MCP / JSON-RPC parsing and the canonical `AgentEvent` every stage uses | Phase 0 |
| `crates/sentinel-engine` | Deterministic detection (text scanner, shadowing, pins, argument guards), tool capability labels, session taint, trajectory analytics, policy presets | Phase 1–3 |
| `crates/sentinel-ledger` | Append-only HMAC-chained audit log, safe across processes | Phase 1 |
| `crates/sentinel-guard` | The `sentinel` binary (Phase 1–3):
- stdio proxy;
- sandbox and quarantine;
- install and scan;
- policy and approvals;
- web console and HTTP API;
- LLM API proxy;
- corpus replay. | Phase 1–3 |
| `crates/sentinel-ml`, `ml/` | Experimental injection classifier (ONNX, off by default) and its training pipeline | Phase 2 |
| `sdk/python` | Python SDK for the local API (standard library only) | Phase 3 |
| `schemas/agent_event.schema.json` | JSON Schema generated from `sentinel-proto` | Phase 0 |
| `eval/` | Corpora: v0 (1,323 cases), h1 holdout (340), s1 sessions (80), s2 trajectory sessions (40); harness, reports, gates | Phase 0–3 |
| `docs/THREAT_MODEL.md` | STRIDE threat model of the Guard itself | Phase 0 |
| `sentinel/` | 1.x Python package (reference oracle) | Frozen |
| Remote-MCP gateway, team console, Cedar policies, WASM detector SDK | Planned | Phase 4 |

## Develop

Rust 1.89+ (via [rustup](https://rustup.rs)); Python 3.10+ for the evaluation (standard library only).

```
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                     # includes end-to-end proxy tests against a mock MCP server
python eval/corpus/generate.py --check
python -m unittest discover -s eval/tests -v
python eval/run_eval.py --out eval/reports/latest.md --gate sentinel_guard   # needs the release build
python eval/sessions_eval.py --gate developer                               # s1; add --corpus eval/corpus/s2
python -m unittest discover -s sdk/python/tests                             # SDK against the real binary
```

On Windows with the GNU toolchain, avoid dependencies that need a C compiler or `dlltool`
(`ring`, bundled SQLite, `tree-sitter`, clap's `color` feature).

Hooks: `pip install pre-commit && pre-commit install` (gitleaks, ruff, cargo fmt). CI runs the
Rust checks on Windows, macOS and Linux, cargo-deny, gitleaks, and the evaluation with the Phase 1 and
session gates (s1, s2), plus the SDK tests.

## License

MIT
