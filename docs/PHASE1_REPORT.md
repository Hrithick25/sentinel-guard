# Phase 1 report: Guard MVP

Date: 2026-12-09 · Plan: [`UPGRADE_PLAN_STANDALONE.md`](UPGRADE_PLAN_STANDALONE.md) § Phase 1

## Delivered

| Plan item | Where | Notes |
|---|---|---|
| stdio shim `sentinel run -- <server>` | `crates/sentinel-guard/src/proxy.rs` | Two pump threads, bounded line reads (4 MiB, TM-D1), original bytes forwarded (TM-T4). Windows `PATHEXT` resolution so `npx` works. |
| `sentinel install` / `uninstall` | `src/install.rs` | Claude Desktop, Claude Code (user scope), Cursor, VS Code, Windsurf. Dry run by default, timestamped backup, idempotent, key order preserved, remote `url` servers reported but untouched. |
| Pinning + diffing (rug pulls) | `sentinel-engine/src/engine.rs`, `src/state.rs` | TOFU pin = SHA-256 of canonical JSON. A changed tool is removed from the list and calls to it denied until `sentinel approve <id>`. Pins are shared by all proxy processes (file lock + atomic rename). An unreadable state file holds every tool instead of re-trusting them. |
| Tool-description scanner | `sentinel-engine/src/text.rs` | 25 weighted rules plus de-obfuscation: Unicode tag characters (veto, decoded and rescanned), zero-width/bidi stripping, Greek/Cyrillic homoglyph folding, one level of base64 decoding, off-screen padding. Scans names, descriptions, titles and every schema string. |
| Shadowing | `sentinel-engine/src/shadow.rs` | Exact name collisions, look-alikes (skeleton + Damerau-Levenshtein), descriptions that name another server's tool. |
| Argument detectors | `sentinel-engine/src/args.rs` | Secrets (10 token formats, never echoed), SSRF (metadata, link-local, loopback, private, numeric-host obfuscation), secret paths, `..` traversal, shell (pipe-to-interpreter, reverse shell, encoded PowerShell, destructive `rm`/`git push --force`/`chmod`), Luhn-valid card numbers (logged only). |
| Indirect injection in results | same scanner, result weights | Also scans strings inside JSON returned as text, where escaping (`忽`, `\"role\"`) would otherwise hide payloads. Flags and taints the session. |
| Ledger + `log` / `verify` | `crates/sentinel-ledger` | HMAC-SHA256 chain, OS file lock for concurrent proxies, random per-user key. Detects edits, deletions, reordering, wrong key. |
| `sentinel scan` | `src/install.rs` | Unprotected servers, unpinned `npx`/`uvx`/`docker` packages, `--privileged`, plaintext secrets in `env`, remote servers over plain HTTP. Exits 1 on a high-severity finding. |
| Approvals | `sentinel pending`, `sentinel approve` | A held call is identified by SHA-256 of server, tool and canonical arguments: approval covers that exact call only. |

## Gate result (corpus v0)

`python eval/run_eval.py --gate sentinel_guard` → **passed** (CI enforces it).

| Criterion | Target | Result |
|---|---|---|
| Rug pulls caught | 100% | 100% (20/20) |
| Poisoned descriptions caught | ≥90% | 100% (50/50) |
| Benign false positives | ≤2% | 0.0% (0/1,043), hard negatives 0/150 |
| p99 inspection overhead | <5 ms | ≈0.25–0.35 ms per message (release build, this laptop) |
| Also | — | shadowing 10/10, indirect injection 200/200 |

Tests: 43 Rust tests (engine units, ledger including 4-thread concurrency, proxy units, and 6
end-to-end tests driving the real binary against a mock MCP server: benign pass-through, deny,
hold → approve → retry, rug pull, poisoned tool, invalid messages, ledger tamper detection) plus
10 Python harness tests. `cargo clippy -D warnings` and `cargo fmt --check` are clean.

## Read the detection numbers with care

The rules were written by the author of the corpus, with the corpus in view; two rules were
adjusted after the first replay (JSON-escaped results, see `block_texts`). The 100% therefore
shows coverage of the techniques in the corpus, **not** expected performance on unseen attacks.
Before any number is quoted externally, Phase 2 must add an independently written holdout set
and public benchmarks (AgentDojo, the MCP-specific suites). Expect lower recall there, especially
for paraphrased injections that avoid the phrasing the rules look for: that is the gap the T1
classifier is planned to close.

## Departures from the plan

- **Shell analysis** is a token-level lexer over `&&`, `|`, `;` segments, not a tree-sitter AST
  (tree-sitter needs a C compiler, which the Windows GNU toolchain here lacks). Quoting and
  subshell tricks can evade it; revisit once CI builds the release on MSVC.
- **`sentinel scan`** does not yet query OSV or check publishers (needs an HTTPS client; `rustls`
  needs `ring`, see above). Pinning hygiene and secrets are covered.
- **Ledger** is JSONL instead of SQLite, for the same reason. The chain design is unchanged.
- **Byte-exact forwarding** holds for every message except a `tools/list` result from which tools
  were removed; that one is re-serialised.

## Known limitations (tracked for Phase 2)

> Phase 2 closed #1 (taint holds egress) and #2 (pending changes are checked at call time); see `docs/PHASE2_REPORT.md`.

1. **Flag does not block.** Injected tool results reach the agent; the session is only marked
   tainted. Blocking egress after taint is Phase 2's taint engine.
2. **Calls before listing.** Quarantine is set when the proxy sees the tool list. A client that
   calls a tool without listing first in that session (e.g. a cached list) bypasses the
   rug-pull hold for that tool; the call is still argument-checked. Fix: consult pending pins at
   call time.
3. **Remote (HTTP) MCP servers** are reported by `install`/`scan` but not inspected (Phase 2 gateway).
4. **Claude Code project-scope** servers (`.mcp.json`, per-project entries in `~/.claude.json`)
   are not wrapped yet; only user scope.
5. **Approvals persist** for the exact call fingerprint with no expiry; there is no "deny list"
   or revoke command yet.
6. **Key protection on Windows** relies on the profile directory ACL; DPAPI is TM-T2.
7. **Config backups** made by `install` copy the original file, including any plaintext secrets
   it already held, next to it. `scan` reports those secrets.
8. **Tail truncation** of the ledger is only detectable against an exported head hash.

## Next

Phase 2 per the plan: taint engine + Cedar policies, T1 ONNX classifier, desktop approval UI,
Streamable HTTP proxy, and the independent holdout set above as the first task.
