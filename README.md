# Sentinel

Sentinel inspects AI agent tool calls and results. Its new standalone SDK also checks a specific business action. An agent can request a client report by reference. The host verifies the job, recipient and exact file version before a trusted adapter receives the bytes. A persistent journal prevents a second attempt on the same job.

**Status • developer prototype.** The first target is recurring client reports for independent professionals and small teams. The package includes `sentinel-release preview`, which checks a batch of planned sends against your records and looks for other clients' details inside the files. Documents can be in a local folder, SharePoint or OneDrive for Business. It sends nothing. A hosted service, enterprise identity and live delivery connectors remain proposed.

- [SDK architecture, trust boundaries and migration](docs/SDK_ARCHITECTURE.md)
- [Local verification and limits](docs/SDK_VALIDATION.md)
- [Downloads](https://github.com/Hrithick25/sentinel-guard/releases) for Windows, Linux and macOS
- [Preview a batch of reports](sdk/standalone/README.md#preview-a-batch-without-sending)
- [Standalone Python API and build instructions](sdk/standalone/README.md)

## Run the standalone SDK

Build from the repository root with Rust 1.89+ and CPython 3.10+, or install a matching wheel. The wheel embeds the Rust engine. No console, API token or model is required.

```sh
python -m pip install ./sdk/standalone
python sdk/standalone/examples/replay.py
python sdk/standalone/examples/check_clients.py
```

The examples run locally. The first compares ordinary call inspection with job-specific checks. The second crosses ten jobs, contacts and documents. See [the SDK guide](sdk/standalone/README.md) for the trusted resolver and adapter contract.

| Need | Entry point |
|---|---|
| In-process Python checks and optional document releases | [sentinel_sdk](sdk/standalone), distribution sentinel-action-sdk |
| Embedded Rust inspection | [sentinel_sdk::Session](crates/sentinel-sdk/src/lib.rs) |
| HTTP inspection and local administration | [sentinel_guard.Client](sdk/python), requires `sentinel ui` |
| MCP wrapping, sandbox, console or model API proxy | [Sentinel Guard](crates/sentinel-guard) below |

The Guard's [Phase 3 overview](docs/PLATFORM_OVERVIEW.md) and [original roadmap](docs/UPGRADE_PLAN_STANDALONE.md) are historical. [Benchmark v1](docs/BENCHMARK_V1.md) reports only 32.2% recall in the one blind Phase 1 test. The old root [Python package](docs/BASELINE_REVIEW.md) remains frozen.

## What the Guard does

`sentinel` sits between an MCP client (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf)
and a local MCP server. It inspects traffic in both directions. Wrappers started for the same client share one taint history, so an injection read through one server holds sends through another. Tool-name collisions and call loops are still checked per server.

| Traffic | What happens |
|---|---|
| `tools/list` | Poisoned tool descriptions and schemas, look-alike or colliding tool names and descriptions that steer another server's tools are **removed** from the list. Every accepted tool is pinned (SHA-256 of its canonical definition); a later change is **held** until you approve it (rug pull). |
| `tools/call` | Pipe-to-shell, reverse shells and cloud-metadata SSRF are **denied**; secrets in arguments, `rm -rf ~`, force pushes, secret paths, path traversal and private-network URLs can be **held** depending on the preset. The client receives a JSON-RPC error explaining why. |
| Tool results, resources, prompts, sampling | Indirect prompt injection (including hidden, encoded, homoglyph and multilingual forms) is **flagged**. The result is delivered, but the session remembers what came in: untrusted content, private data, credentials, and the addresses untrusted content named. |
| Calls that can send data out | **Session taint** (the "lethal trifecta"): a credential seen earlier is **denied** from leaving; a call after a detected injection, a call carrying private data while untrusted content is in the session, or a send to an address that untrusted content asked for is **held**. This catches injections the scanner misses, because it watches where data goes, not how the request was worded. |
| Whole session | Repeated calls, retry storms, bursts, unusual arguments and risky memory writes can trigger flags or holds. |

Guard attempts to write an HMAC-chained audit record for every call. Inspection can continue if the ledger is unavailable. `sentinel verify` also detects missing newest records; set `SENTINEL_AUDIT_HEAD` to a path under separate control so one person cannot edit both files.

A tool name does not always show that it sends data. State it in `policy.json`: `"tool_capabilities": {"record_merge": ["egress"]}`. `"require_registered": true` refuses tools the server never listed.

**Limit:** a program with free use of your user account can edit Sentinel's files directly. The terminal check and command rules stop an agent from casually approving itself. Run untrusted servers with `--sandbox`, or run the Guard as a different user, for a real boundary. The embedded package uses a separate, local SQLite journal for document release attempts.

`sentinel llm-proxy` checks supported Anthropic Messages and OpenAI Chat Completions tool traffic. Other endpoints such as OpenAI Responses can pass through uninspected. Use an explicit `x-sentinel-session` value per conversation. Check the actual tool executor when a provider or client can bypass the proxy.

## Use

```
cargo build --release -p sentinel-guard          # → target/release/sentinel(.exe)

sentinel scan                    # audit MCP client configs: unprotected servers, unpinned packages, plaintext secrets
sentinel install                 # show which servers would be wrapped (dry run)
sentinel install --apply         # wrap them (a backup of each config is kept); restart the client
sentinel pending                 # held calls and changed tools waiting for you
sentinel approve <id>            # allow one retry in that session within 15 minutes, or accept a tool change
sentinel ui                      # web console + HTTP API on 127.0.0.1:47615 (admin address, printed only on a terminal)
# approve, release, uninstall --apply and policy changes ask for confirmation in a real terminal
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

From the existing HTTP client (see [`sdk/python/README.md`](sdk/python/README.md)):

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
| `crates/sentinel-guard` | CLI, stdio and model proxies, sandbox, console, approvals and replay | Phase 1–3 |
| `crates/sentinel-sdk` | Shared Rust session API for embedded and hosted inspection | Current |
| `sdk/standalone` | Python wheel, native bindings, document release checks and offline demos | Prototype |
| `crates/sentinel-ml`, `ml/` | Experimental injection classifier (ONNX, off by default) and its training pipeline | Phase 2 |
| `sdk/python` | Python SDK for the local API (standard library only) | Phase 3 |
| `schemas/agent_event.schema.json` | JSON Schema generated from `sentinel-proto` | Phase 0 |
| `eval/` | Corpora: v0 (1,323 cases), h1 holdout (340), s1 sessions (80), s2 trajectory sessions (40); harness, reports, gates | Phase 0–3 |
| `docs/THREAT_MODEL.md` | STRIDE threat model of the Guard itself | Phase 0 |
| `sentinel/` | 1.x Python package (reference oracle) | Frozen |
| Fleet console, gateway and general plugin system | Deferred pending pilot evidence | Proposed |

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
python -m unittest discover -s sdk/python/tests                             # HTTP client against the real binary
python -m unittest discover -s sdk/standalone/tests                         # install the embedded package first
```

On Windows with the GNU toolchain, avoid dependencies that need a C compiler or `dlltool`
(`ring`, bundled SQLite, `tree-sitter`, clap's `color` feature).

Hooks: `pip install pre-commit && pre-commit install` (gitleaks, ruff, cargo fmt). CI runs the
Rust checks on Windows, macOS and Linux, cargo-deny, gitleaks, and the evaluation with the Phase 1 and
session gates (s1, s2), plus the SDK tests.

## License

MIT
