# SENTINEL Guard — Threat Model (v0)

> **Historical Guard document.** See the [SDK architecture](SDK_ARCHITECTURE.md) for present priorities, implementation status and security limits.

**Date:** 2026-12-09 · **Scope:** the local Guard (daemon, stdio shim, HTTP proxy, desktop app, CLI, local stores) as designed in `UPGRADE_PLAN_STANDALONE.md` §4. The Console and Gateway get their own models in Phase 4.
**Method:** STRIDE per trust boundary. Each threat has an ID that later code, tests and ADRs reference, for example `TM-S2`.

This document is about attacks **on SENTINEL itself**. Attacks SENTINEL *detects* (tool poisoning, injection, exfiltration) are the product's job and live in `eval/corpus/`.

---

## 1. System and trust boundaries

```
   [ MCP client: Claude Desktop / Cursor / VS Code ]          (B1) client ↔ shim: stdio pipes
                    │ stdio                                              config file rewrite
                    ▼
   [ sentinel shim ]──IPC (B2)──►[ sentinel-guard daemon ]──IPC (B3)──►[ desktop app / CLI ]
                    │ stdio (B4)            │                                   ▲
                    ▼                       │ (B5) disk                          │ user
   [ MCP server process ] ◄── sandbox ──────┤ SQLite ledger, pins, policies,   │
        (untrusted code)                    │ models, config                    │
                                            │ (B6) network: OSV / updates / Console
                                            ▼
                                  [ internet / Console ]
```

| Boundary | What crosses it | Who is on the other side |
|---|---|---|
| B1 | JSON-RPC from the agent; the MCP client config file | The agent, which may be hijacked by injected content |
| B2/B3 | Decisions, approvals, events | Any local process that can reach the IPC endpoint |
| B4 | JSON-RPC from the server; the server process itself | **Untrusted third-party code** |
| B5 | Ledger, pins, policies, keys, ML models | Any local user or malware with file access |
| B6 | Vulnerability data, threat intel, updates, policy bundles | Network attacker, compromised feed |

**Assets, in priority order:** (A1) correct allow/deny decisions; (A2) the user's secrets and data passing through the proxy; (A3) integrity of the audit ledger; (A4) integrity of pins and policies; (A5) availability of the user's agent; (A6) the Guard's own code and update channel.

**Assumptions:** the OS kernel and the user's account are not already fully compromised. SENTINEL raises the bar against malware running as the same user but cannot defeat it. MCP clients honour their config files.

---

## 2. STRIDE

### Spoofing
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-S1 | A local process connects to the daemon IPC and approves its own held request, or fakes UI decisions. | Named pipe / Unix socket with an OS ACL limited to the user. Peer credential check (`GetNamedPipeClientProcessId` → signed app binary path; `SO_PEERCRED` on Linux). No TCP listener for control. Approvals require a per-launch nonce known only to the app. | 1–2 |
| TM-S2 | A malicious MCP server claims another server's identity (same name) to inherit its pins or trust. | `server_id` = hash of the launch spec (stdio) or the origin URL (HTTP), never the display name. Same-name tools across servers are flagged as shadowing. | 1 |
| TM-S3 | A forged policy bundle or threat-intel feed. | Signed bundles (minisign/Sigstore) with a pinned public key. Reject unsigned bundles or version rollback. | 4 |
| TM-S4 | The agent is tricked into sending an `approval: granted` field in arguments. | Approval state exists only in the daemon, keyed by event id. Nothing in the JSON-RPC payload is ever read as an approval. | 2 |

### Tampering
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-T1 | A server or malware edits the MCP client config to remove the shim (bypass). | `sentinel scan` and the daemon watch client configs and alert on unwrapped servers. Enterprise mode can use MDM-managed configs. | 1 |
| TM-T2 | Pins or policies edited on disk to allow-list a malicious tool. | HMAC over each pin and policy record, with the key in the OS keystore (DPAPI / Keychain / libsecret). A mismatch fails closed for that server. | 1 |
| TM-T3 | Ledger rows edited or deleted to hide an incident. | HMAC hash chain (ported from `core/store.py`). The head is periodically exported to the desktop app's store and, when present, the Console. `sentinel verify`. | 1 |
| TM-T4 | Message tampering inside the shim (TOCTOU between inspect and forward). | Inspect and forward the **same byte buffer**. Never re-serialise for forwarding unless the decision is "redact", in which case re-serialise from the inspected structure. | 1 |
| TM-T5 | ML model files swapped to blind detection. | Models ship inside the signed installer with a SHA-256 manifest, verified at load. | 2 |

### Repudiation
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-R1 | "I never approved that call." | Each approval is a ledger record with event id, exact argument hash, UI nonce and timestamp. | 2 |
| TM-R2 | Gaps in the audit trail when the daemon crashes. | Write-ahead: the decision is recorded before the message is forwarded. On restart, a `crash_recovered` record. | 1 |

### Information disclosure
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-I1 | The ledger or logs leak prompt, tool-argument or secret content. | Content is stored as hashes by default (same rule as `LocalEventStore`). Secrets are redacted *before* logging. Opt-in full capture is per server and expires. | 1 |
| TM-I2 | The desktop UI or approval dialog is readable by other apps. | Local IPC only, no web server, no remote debugging port in release builds. | 2 |
| TM-I3 | Supply-chain lookups (OSV, registries) leak what servers the user runs. | Batch queries, no user identifiers, an offline mirror option. Document what is sent. | 3 |
| TM-I4 | Crash dumps contain message bodies. | Disable full dumps in release. Panic handler logs metadata only. | 1 |

### Denial of service
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-D1 | Huge or deeply nested messages exhaust memory or CPU. | Byte limit at parse (`DEFAULT_MAX_MESSAGE_BYTES`), serde recursion limit, bounded correlator (`Correlator::new(cap)`) — **implemented in `sentinel-proto`**. | 0 |
| TM-D2 | Regex or classifier blow-up on crafted input (ReDoS). | Rust `regex` (linear time), inspection windows capped per message, per-detector deadline with a degraded result. | 1 |
| TM-D3 | Approval flood: a server or agent triggers hundreds of holds to make the user click "allow all". | Per-session prompt budget. Over budget, deny with a message instead of prompting. Group identical holds. | 2 |
| TM-D4 | SENTINEL failure breaks the user's agent. | An explicit per-policy `on_guard_error` setting (`fail_open` for developer, `fail_closed` for strict). Health shown in the tray. | 1 |

### Elevation of privilege
| ID | Threat | Mitigation | Phase |
|---|---|---|---|
| TM-E1 | A parser bug in the Guard is exploited by a hostile server message. | Memory-safe Rust, `unsafe_code = "forbid"` workspace lint, cargo-fuzz targets on `JsonRpcMessage::parse` and `normalize`. | 0 (lint), 1 (fuzz) |
| TM-E2 | A sandboxed server escapes to user privileges. | OS sandbox primitives only (AppContainer, Landlock+seccomp, macOS sandbox profiles), least-privilege allow-lists, no shared IPC handle passed to the child. | 3 |
| TM-E3 | A third-party detector plugin abuses the host. | WASM (wasmtime) with no WASI filesystem or network by default, plus fuel and memory limits. | 3 |
| TM-E4 | A malicious update. | TUF-based updater, signed installers (Authenticode / notarisation), reproducible builds. | 5 |
| TM-E5 | The daemon runs elevated and becomes a privilege-escalation target. | The Guard runs as the **user**, never as SYSTEM/root. Only the optional sandbox helper needs extra rights, and it accepts a fixed, validated command set. | 1 |

---

## 3. Residual risks (accepted for now)

1. **Same-user malware** can stop the daemon or rewrite configs. It is detected and reported, not prevented.
2. **Clients that ignore config** (agents embedding MCP servers directly) are invisible to the shim. They are covered only through the HTTP proxy or the SDK.
3. **Classifier evasion** is assumed possible. That is why decisions on exfiltration rest on taint state and policy, not on classifier scores alone.

## 4. Review triggers

Revisit this model when a new transport is added, when IPC or the approval flow changes, when the sandbox ships, and before every major release.
