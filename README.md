# SENTINEL

Runtime security for AI agents: an MCP-aware guard that catches tool poisoning, rug pulls,
cross-server shadowing, indirect prompt injection and data exfiltration before they cause damage.

> **Status: Phase 2 of the 2.0 rebuild (session taint, policy, approvals UI).** The plan is in
> [`docs/UPGRADE_PLAN_STANDALONE.md`](docs/UPGRADE_PLAN_STANDALONE.md); what each phase delivered,
> how it scores and what it does not do yet is in [`docs/PHASE1_REPORT.md`](docs/PHASE1_REPORT.md)
> and [`docs/PHASE2_REPORT.md`](docs/PHASE2_REPORT.md).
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

Every decision is written to a tamper-evident audit log (HMAC hash chain).

## Use

```
cargo build --release -p sentinel-guard          # → target/release/sentinel(.exe)

sentinel scan                    # audit MCP client configs: unprotected servers, unpinned packages, plaintext secrets
sentinel install                 # show which servers would be wrapped (dry run)
sentinel install --apply         # wrap them (a backup of each config is kept); restart the client
sentinel pending                 # held calls and changed tools waiting for you
sentinel approve <id>            # allow that exact call, or accept that tool change
sentinel ui                      # the same, as a local web page (127.0.0.1 only, random token)
sentinel policy --preset strict  # developer (default), strict or enterprise
sentinel policy --mode shadow    # decide and log, block nothing (try it out first)
sentinel policy --allow-host "*.internal.example"   # hosts calls may always reach
sentinel log --limit 50          # recent audit records
sentinel verify                  # check the audit log's hash chain
sentinel uninstall --apply       # put the configs back
```

`sentinel ui` shows what is waiting, with the reasons and a before/after view of changed tools:

![Approval page](docs/img/approvals-pending.png)

`install`, `uninstall` and `scan` accept `--config <file>` to work on one file only. State lives
in `$SENTINEL_HOME`, else `%LOCALAPPDATA%\Sentinel`, `~/Library/Application Support/Sentinel` or
`$XDG_DATA_HOME/sentinel`.

## Repository layout

| Path | What | Status |
|---|---|---|
| `crates/sentinel-proto` | MCP / JSON-RPC parsing and the canonical `AgentEvent` every stage uses | Phase 0 |
| `crates/sentinel-engine` | Deterministic detection (text scanner, shadowing, pins, argument guards), tool capability labels, session taint, policy presets | Phase 1–2 |
| `crates/sentinel-ledger` | Append-only HMAC-chained audit log, safe across processes | Phase 1 |
| `crates/sentinel-guard` | The `sentinel` binary: stdio proxy, install/scan, policy, approvals (CLI and local web page), corpus replay | Phase 1–2 |
| `schemas/agent_event.schema.json` | JSON Schema generated from `sentinel-proto` | Phase 0 |
| `eval/` | Corpora: v0 (1,323 cases), h1 holdout (340), s1 multi-step sessions (80); harness, reports, gates | Phase 0–2 |
| `docs/THREAT_MODEL.md` | STRIDE threat model of the Guard itself | Phase 0 |
| `sentinel/` | 1.x Python package (reference oracle) | Frozen |
| ML classifier, Cedar policies, sandbox, HTTP gateway, `apps/desktop`, `console/` | Planned (see the Phase 2 report for what blocks them) | Phases 2–4 |

## Develop

Rust 1.89+ (via [rustup](https://rustup.rs)); Python 3.10+ for the evaluation (standard library only).

```
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                     # includes end-to-end proxy tests against a mock MCP server
python eval/corpus/generate.py --check
python -m unittest discover -s eval/tests -v
python eval/run_eval.py --out eval/reports/latest.md --gate sentinel_guard   # needs the release build
```

On Windows with the GNU toolchain, avoid dependencies that need a C compiler or `dlltool`
(`ring`, bundled SQLite, `tree-sitter`, clap's `color` feature).

Hooks: `pip install pre-commit && pre-commit install` (gitleaks, ruff, cargo fmt). CI runs the
Rust checks on Windows, macOS and Linux, cargo-deny, gitleaks, and the evaluation with the Phase 1 gate.

## License

MIT
