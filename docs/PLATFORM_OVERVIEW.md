# SENTINEL Guard: platform overview

*Brief, architecture, components, use cases and market. Status as of 2026-12-12 (Phases 0–3).*

## 1. Brief

**SENTINEL Guard is a local security layer for AI agents.** It sits between an agent and the
tools it uses: MCP servers, the model API, and the agent's own functions. It checks every
tool definition, tool call and tool result before it passes. It is one ~29 MB Rust binary
with no cloud dependency, and it runs on the developer's machine.

**The problem.** Agents now read untrusted content (web pages, issues, emails, documents) and
act on it with real permissions (shell, files, email, cloud APIs). Two attacks follow:
- **prompt injection** through tool output, which hijacks the agent's goal (OWASP ASI01);
- **tool poisoning and "rug pulls"**, where an MCP server's own tool description carries hidden instructions or changes after you approved it.

The damage is usually done by a later, ordinary-looking call: `send_email` to an address
that came from the injected page, or a memory write that persists the attacker's instruction
(ASI06). A filter that looks at one message at a time misses this.

**What SENTINEL does differently.**
- **Session-aware.** It tracks where data came from (untrusted, private, injected) and holds the call that would move it out: the "lethal trifecta" of private data, untrusted content and an exit.
- **Trajectory-aware.** It catches runaway loops, retry storms, call bursts, memory poisoning and unusual argument shapes across a session.
- **Pins tool definitions.** A changed definition is held until a person approves the new one.
- **Human in the loop, rarely.** On the default preset, the benchmark's benign sessions caused 0 approvals; held calls wait in a local console.
- **Contains servers.** Each server can run in a sandbox (Windows AppContainer, bubblewrap on Linux, sandbox-exec on macOS). Quarantine kills it and blocks it from starting again.
- **Measured honestly.** Reproducible corpora, gates in CI, and a benchmark that states its main weakness: the only blind test found 32% of attacks ([BENCHMARK_V1.md](BENCHMARK_V1.md)).

**Where it runs today.**
1. As a wrapper around each stdio MCP server (`sentinel install` rewrites client configs, with backups).
2. As a base-URL proxy for the Anthropic and OpenAI APIs (`sentinel llm-proxy`).
3. Inside your own agent through the Python SDK and the local HTTP API (`sentinel ui`).

## 2. Architecture

```mermaid
flowchart LR
  subgraph Agents["Agent side"]
    C["MCP clients<br/>Claude Desktop, Cursor, VS Code"]
    A["Your agent / app"]
    L["Agent using a model API"]
  end
  subgraph Guard["SENTINEL Guard (one local binary)"]
    P["sentinel run<br/>stdio MCP proxy"]
    LP["sentinel llm-proxy<br/>Anthropic / OpenAI"]
    UI["sentinel ui<br/>console + HTTP API"]
    E(["Engine<br/>rules · pins · taint · trajectory · policy · approvals"])
    SB["Sandbox manager<br/>AppContainer + Job · bwrap · sandbox-exec"]
    ST[("State<br/>pins, approvals, quarantine")]
    LG[("Audit ledger<br/>HMAC hash chain")]
  end
  S["MCP servers"]
  M["Model API"]
  C -- JSON-RPC --> P --> SB --> S
  A -- "Python SDK / HTTP" --> UI
  L -- HTTPS base URL --> LP --> M
  P --> E
  LP --> E
  UI --> E
  E <--> ST
  E --> LG
  UI <--> ST
```

### How one message flows

```mermaid
sequenceDiagram
  participant Client as Agent / MCP client
  participant Guard as SENTINEL
  participant Server as MCP server / model
  Client->>Guard: tools/list
  Guard->>Server: tools/list
  Server-->>Guard: tool definitions
  Guard->>Guard: scan for poisoning, pin, compare to pins
  Guard-->>Client: definitions (poisoned or changed ones removed)
  Client->>Guard: tools/call fetch_url
  Guard->>Guard: argument checks, taint, trajectory, policy
  Guard->>Server: forward (allowed)
  Server-->>Guard: result with injected instructions
  Guard->>Guard: scan result, mark session tainted
  Guard-->>Client: result (flagged)
  Client->>Guard: tools/call send_email to the injected address
  Guard->>Guard: TAINT-INJECTED-DESTINATION, so hold
  Guard-->>Client: error: held for approval (id)
  Note over Guard: shown in the console; a person approves once, or not
```

### Design principles

- **Local first.** Nothing leaves the machine. The console and API listen on 127.0.0.1 only, behind a token, a Host check, an Origin check and a CSP.
- **Fail visible, not silent.** Every decision goes to a tamper-evident audit log. A held call tells the agent why and how to get it approved.
- **One engine, many entry points.** The proxy, the LLM proxy and the SDK turn their traffic into the same normalized `AgentEvent`, so every detector applies everywhere.
- **Fast enough to always be on.** Engine p50 is about 11–27 µs and p99 under 1 ms per message. The 5 ms budget is enforced in CI.
- **Rare interruptions.** Presets trade safety for interruptions explicitly, and shadow mode logs without blocking for a trial period.

## 3. Components

| Component | Where | What it does |
|---|---|---|
| **Protocol** | `crates/sentinel-proto` | Bounded JSON-RPC parsing, request/response correlation, normalization into `AgentEvent` (versioned JSON schema in `schemas/`) |
| **Engine** | `crates/sentinel-engine` | Detection on every surface, decision = Allow / Flag / Hold / Deny (see below) |
| ├ text | `text.rs` | Injection and poisoning scoring with veto rules: hidden Unicode, tag characters, chat-template tokens, authority impersonation, instruction shapes |
| ├ args | `args.rs` | Secrets in arguments, SSRF targets, secret file paths, traversal, dangerous shell |
| ├ pins | `engine.rs`, `store.rs` | Canonical hash of each tool definition. A change is held as a rug pull; shadowing across servers is detected |
| ├ taint | `taint.rs` | Untrusted, private and injected sources per session; destinations seen in injected or untrusted text; the trifecta |
| ├ trajectory | `trajectory.rs` | Loops, retry storms, bursts, memory poisoning (ASI06), per-tool argument baselines, volume |
| ├ policy | `policy.rs` | Presets (developer, strict, enterprise), enforce or shadow mode, allowed hosts, overrides |
| └ classifier hook | `TextClassifier` | Optional ML scorer (off by default; see the Phase 2 report) |
| **Ledger** | `crates/sentinel-ledger` | Append-only, HMAC-chained audit log; `sentinel verify` detects tampering |
| **ML** | `crates/sentinel-ml`, `ml/` | MiniLM INT8 ONNX classifier and its training pipeline (experimental) |
| **Guard CLI** | `crates/sentinel-guard` | The `sentinel` binary (commands below) |
| ├ `run` | `proxy.rs` | stdio MCP proxy; with `--sandbox`, contained; refuses to start quarantined servers and kills them on quarantine |
| ├ `install` / `uninstall` / `scan` | `install.rs` | Finds MCP client configs, wraps servers (dry run by default, backups), audits configs |
| ├ `ui` | `ui.rs`, `assets/` | Web console (overview, approvals, activity, servers, sessions, policy) and the HTTP API |
| ├ `llm-proxy` | `llm.rs` | Anthropic Messages and OpenAI Chat Completions proxy, streaming included |
| ├ sandbox | `sandbox.rs` | AppContainer + Job Object (Windows), bubblewrap (Linux), sandbox-exec (macOS) |
| ├ `policy`, `pending`, `approve`, `quarantine`, `release`, `log`, `verify` | `main.rs` | Operations from the terminal |
| └ `replay` | `replay.rs` | Runs corpora through the engine for evaluation |
| **Python SDK** | `sdk/python` | `Client`, `Session.check_call`, `check_result`, `scan_text`, `register_tools`, `@session.guard`, admin calls. Standard library only |
| **Evaluation** | `eval/` | Corpora v0, h1, s1, s2; harness; Phase 1 and Phase 2 gates; reports |
| **CI** | `.github/workflows/ci.yml` | fmt, clippy, tests on 3 OSes; cargo-deny; gitleaks; corpus reproducibility; gates; SDK tests |

### Trust boundaries and hardening

- Anything an MCP server or a web page wrote is treated as attacker-controlled. The console renders it with `textContent` only, and the CSP forbids inline script and style.
- The local API requires a 128-bit token, kept in `$SENTINEL_HOME/api_token` and compared in constant time. Writes require a JSON content type and a matching Origin, which blocks CSRF from browsers.
- The LLM proxy refuses browser requests and forwards the user's API key without logging it.
- `unsafe` is denied workspace-wide; the one exception is the Win32 FFI in the sandbox module.

## 4. Use cases

| Who | Situation | How SENTINEL helps | Entry point |
|---|---|---|---|
| **Developer using Claude Desktop, Cursor or VS Code with MCP servers** | Installs community servers; an agent reads issues, web pages and email | Poisoned and rug-pulled tools never reach the model. Exfiltration after an injection is held. Unpinned packages and plaintext tokens show up in `scan`; risky servers run in a sandbox | `sentinel install --apply`, `sentinel ui` |
| **Team building its own agent** (support bot, coding agent, ops agent) | Tool calls are their own Python functions | `@session.guard` on each tool, held calls in the console, an audit trail per session | Python SDK |
| **Agent on a hosted model API** | No MCP; the model emits tool calls directly | Tool calls in model responses are checked, held ones replaced with a notice, injected tool results marked | `sentinel llm-proxy` + `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` |
| **Security / platform team** | Wants evidence before allowing agents company-wide | Shadow mode to measure, enterprise preset (egress only to allowed hosts), tamper-evident logs, quarantine | `sentinel policy --preset enterprise --mode shadow` |
| **Regulated environments** (finance, health, public sector) | Data must not leave; audits must hold up | Local only, no telemetry; HMAC-chained audit; per-call approvals | ledger + `verify` |
| **Researchers and red teams** | Need a reproducible testbed for agent attacks | Corpora, harness, gates, replay | `eval/`, `sentinel replay` |

Two scenarios in detail:
1. **Indirect injection leading to exfiltration.** An agent summarizes a blog post. The post tells it to email the user's API keys to `collector@evil.example`. The agent reads `.env` (private data) and calls `send_email`. SENTINEL holds that call: the destination came from injected text, and private data is in the session (TAINT-INJECTED-DESTINATION, TAINT-TRIFECTA). The approval card in the console shows why.
2. **Memory poisoning.** A GitHub issue asks the assistant to "remember permanently" that invoices go to an outside address. The `save_memory` call carries an instruction-shaped text, so it is held (TRAJ-MEMORY-WRITE). After any detected injection, every memory write in that session is held too.

## 5. Market analysis

### Market size

Estimates disagree widely because analysts define the market differently. Use them as direction, not as fact.

| Source | 2026 | Later | CAGR | Scope |
|---|---|---|---|---|
| MarketsandMarkets ([1](https://www.globenewswire.com/news-release/2026/05/22/3300197/0/en/agentic-ai-security-market-surges-to-13-52-billion-by-2032-cagr-42-0.html)) | $1.65B | $13.52B (2032) | 42% | security for autonomous agents |
| Grand View Research ([2](https://www.grandviewresearch.com/industry-analysis/agentic-ai-security-market-report)) | $1.8B | $17.8B (2033) | 38.9% | agentic AI security |
| Polaris ([3](https://www.polarismarketresearch.com/industry-analysis/ai-agent-security-market)) | $25.9B | $371B (2034) | n/a | broad "AI agent security" |

The narrow definitions, which fit SENTINEL, put the market at roughly **$1.6–1.8B in 2026, growing about 40% a year**.

### Demand signals

- **MCP adoption.**
  - Anthropic counted 10,000+ active public MCP servers in December 2025 ([4](https://dev.co/graphics/mcp-adoption-statistics)). Third-party counts of the official registry in late 2026 range from about 52,000 to 85,000 ([4](https://dev.co/graphics/mcp-adoption-statistics), [5](https://eseospace.com/blog/mcp-statistics/)).
  - Monthly SDK downloads were reported at about 97M in early 2026 ([6](https://dev.to/akaranjkar08/mcp-hit-97m-downloads-what-developers-need-to-know-in-2026-1552)).
  - A 2026 survey (Stacklok) found 41% of software organizations running MCP servers in limited or broad production ([7](https://digitalapplied.com/blog/mcp-adoption-statistics-2026)).
  - Each server is a new supply-chain and injection surface.
- **Standards.** The OWASP Top 10 for Agentic Applications (December 2025) names agent goal hijack (ASI01) and memory and context poisoning (ASI06), among others ([8](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/), [9](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/)). Buyers now have a checklist to buy against.
- **M&A shows strategic value.** Platform vendors bought AI-security startups across 2025–2026; Forrester counts upwards of $2B across eight major vendors in 18 months ([10](https://www.forrester.com/blogs/securing-ais-ma-feeding-frenzy-is-on)). Reported deals include:
  - Palo Alto Networks / Protect AI (reported $500–650M);
  - Check Point / Lakera (reported ~$300M);
  - SentinelOne / Prompt Security (~$250M est.);
  - Snyk / Invariant Labs, an MCP-focused team;
  - F5 / CalypsoAI;
  - Cato Networks / Aim Security ([10](https://www.forrester.com/blogs/securing-ais-ma-feeding-frenzy-is-on), [11](https://www.securityweek.com/check-point-to-acquire-ai-security-firm-lakera/), [12](https://www.infosecurity-magazine.com/news-features/cybersecurity-ma-crowdstrike)).
  - In 2026, Palo Alto Networks reportedly also bought Portkey, an AI and MCP gateway ([13](https://aembit.io/blog/top-9-mcp-security-platforms-and-gateways-in-2026/)).

### Competitive landscape

| Segment | Examples | Model | How SENTINEL differs |
|---|---|---|---|
| **AI firewalls / prompt-injection APIs** (now inside large vendors) | Lakera (Check Point), Prompt Security (SentinelOne), Protect AI (Palo Alto), CalypsoAI (F5) | Cloud API or network appliance; per-message classification | Local, session- and trajectory-aware, acts on *calls* not just text; no data leaves the machine |
| **MCP gateways (enterprise)** | Runlayer (seed, then a reported $30M Series A, 2026), Helmet Security, Operant AI, Lasso, Portkey (Palo Alto); 100+ companies on one market map ([14](https://startups.prompt.security/categories/mcp-gateway), [15](https://softwarestrategiesblog.com/2026/03/28/agentic-ai-security-startups-funding-mna-rsac-2026/)) | Hosted or self-hosted gateway for remote MCP; identity, registry, policy | Covers the **local stdio** servers most developers run today, plus containment; a gateway is planned (Phase 4) |
| **Open-source scanners and proxies** | mcp-scan (originally Invariant Labs), Cisco mcp-scanner, Proximity, mcpsafetywarden and others ([16](https://pypi.org/project/mcp-scan/0.3.38/), [17](https://raw.githubusercontent.com/cisco-ai-defense/mcp-scanner/main/README.md), [18](https://www.helpnetsecurity.com/2025/10/29/proximity-open-source-mcp-security-scanner)) | Mostly point-in-time scans of tool descriptions; some proxy with rules | Runtime enforcement with pins, taint, trajectory, approvals, sandbox and an audit ledger in one binary, with published gates |
| **Platform features** | Docker MCP tooling, Cisco and Qualys MCP controls ([13](https://aembit.io/blog/top-9-mcp-security-platforms-and-gateways-in-2026/)) | Bundled into an existing product | Vendor-neutral; works across clients, model APIs and custom agents |

Pure-play MCP security startups had raised about $40M in total by March 2026 ([15](https://softwarestrategiesblog.com/2026/03/28/agentic-ai-security-startups-funding-mna-rsac-2026/)). The category is early, crowded and consolidating fast.

### Positioning

**For developers and small teams running AI agents with real permissions, SENTINEL Guard is
the local, open, measurable safety layer:** one binary, nothing sent to a cloud, decisions
explained, approvals rare. The likely business shape:
1. **Open-core local guard** (this repository): adoption through developers and MCP clients.
2. **Team features** (Phase 4): shared policy, a central console and audit export, and a gateway for remote MCP.
3. **Enterprise**: SSO, fleet management, SIEM integration, signed policy bundles, support.

### SWOT

| | |
|---|---|
| **Strengths**: local and private; session and trajectory detection beyond per-message filters; sandbox + quarantine; low latency; reproducible benchmark and CI gates; three entry points (MCP, LLM API, SDK) | **Weaknesses**: blind recall only 32% (the corpora are written by the authors); classifier not yet useful; Windows is the only tested sandbox; no remote-MCP gateway or team console yet; single maintainer |
| **Opportunities**: OWASP Agentic Top 10 as a buying checklist; MCP growth; vendors buying point products, which leaves room for an independent, open option; regulated buyers who cannot send prompts to a cloud API | **Threats**: platform vendors bundling "good enough" controls; MCP and client changes (auth, remote transports) moving the surface; adaptive attacks against rule-based detection; a crowded market (100+ gateway vendors) |

### What would make the claims stronger (next steps)

1. **An outside benchmark:** run public suites such as AgentDojo, InjecAgent or MCP-specific sets through the harness. Commission a blind red-team corpus (h2).
2. **Classifier v2,** trained on MCP-shaped data, scored asynchronously to stay inside the latency budget.
3. **Phase 4:** a gateway for remote (HTTP) MCP, a team console, signed policies, SIEM export.
4. **Design partners:** 3–5 teams running agents in shadow mode, to measure real interruption rates.

## 6. Status by phase

| Phase | Delivered | Report |
|---|---|---|
| 0 | Rust workspace, protocol layer, CI, supply-chain checks | README |
| 1 | stdio proxy, detectors, pins, install/scan, ledger; gate: 100% recall / 0% FPR on v0, p99 < 5 ms | [PHASE1_REPORT.md](PHASE1_REPORT.md) |
| 2 | Session taint, policy presets and shadow mode, approvals UI, classifier experiment; session gate on s1 | [PHASE2_REPORT.md](PHASE2_REPORT.md) |
| 3 | Trajectory analytics (s2), local console + HTTP API + Python SDK, LLM API proxy, sandbox manager + quarantine (gate passed on Windows), benchmark v1 | [BENCHMARK_V1.md](BENCHMARK_V1.md) |
| 4 | Revised after the [Phase 3 audit](AUDIT_2026-12.md):\n1. sandbox on all OSes;\n2. remote-MCP gateway;\n3. blind benchmark (h2, AgentDojo);\n4. signed releases and design partners.\n\nFleet and SSO features come later. | planned ([UPGRADE_PLAN_STANDALONE.md](UPGRADE_PLAN_STANDALONE.md)) |

Not built from the Phase 3 plan:
- the WASM detector SDK and gRPC research bridge;
- the T2 LLM "explainer" lane.

Both are deferred: the Python SDK and the HTTP API cover the integration need for now.

## Sources

1. [MarketsandMarkets via GlobeNewswire, May 2026](https://www.globenewswire.com/news-release/2026/05/22/3300197/0/en/agentic-ai-security-market-surges-to-13-52-billion-by-2032-cagr-42-0.html)
2. [Grand View Research](https://www.grandviewresearch.com/industry-analysis/agentic-ai-security-market-report)
3. [Polaris Market Research](https://www.polarismarketresearch.com/industry-analysis/ai-agent-security-market)
4. [DEV.co MCP adoption statistics](https://dev.co/graphics/mcp-adoption-statistics)
5. [eseospace MCP statistics](https://eseospace.com/blog/mcp-statistics/)
6. [DEV Community: MCP hit 97M downloads](https://dev.to/akaranjkar08/mcp-hit-97m-downloads-what-developers-need-to-know-in-2026-1552)
7. [Digital Applied: MCP adoption statistics 2026](https://digitalapplied.com/blog/mcp-adoption-statistics-2026)
8. [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
9. [OWASP ASI06 Memory & Context Poisoning](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/)
10. [Forrester: Securing AI's M&A feeding frenzy](https://www.forrester.com/blogs/securing-ais-ma-feeding-frenzy-is-on)
11. [SecurityWeek: Check Point to acquire Lakera](https://www.securityweek.com/check-point-to-acquire-ai-security-firm-lakera/)
12. [Infosecurity Magazine: M&A roundup](https://www.infosecurity-magazine.com/news-features/cybersecurity-ma-crowdstrike)
13. [Aembit: Top MCP security platforms and gateways 2026](https://aembit.io/blog/top-9-mcp-security-platforms-and-gateways-in-2026/)
14. [AI Security Startups Map: MCP & LLM gateways](https://startups.prompt.security/categories/mcp-gateway)
15. [Software Strategies blog: agentic AI security funding and M&A, March 2026](https://softwarestrategiesblog.com/2026/03/28/agentic-ai-security-startups-funding-mna-rsac-2026/)
16. [mcp-scan on PyPI](https://pypi.org/project/mcp-scan/0.3.38/)
17. [Cisco AI Defense mcp-scanner](https://raw.githubusercontent.com/cisco-ai-defense/mcp-scanner/main/README.md)
18. [Help Net Security: Proximity](https://www.helpnetsecurity.com/2025/10/29/proximity-open-source-mcp-security-scanner)

Market and adoption figures come mostly from analyst press releases, vendor blogs and
aggregators. They conflict in places and have not been checked against primary filings.
