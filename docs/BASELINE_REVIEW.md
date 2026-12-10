# SENTINEL — Baseline Review & Upgrade Plan

**Reviewed:** 2026-12-08 · **Tree:** `sentinel-phase0-1-overlay` (package `sentinel-guardrails-sdk` 4.0.1, gateway reports 5.0.0)
**Method:** static read of every file in this overlay; no code was run (see §1.3 for why).
File references are relative to `sentinel/`.

---

## 0. Executive summary

SENTINEL is a multi-tenant LLM guardrail gateway plus SDK, with a newer domain-agnostic detection core (`sentinel.core`) and a Windows endpoint agent ("JARVIS"). The new core is well built: timeouts per detector, failure isolation, dry-run response actions by default, and a hash-chained audit store. The **gateway around it is not ready for multi-tenant production**. There are three problems to fix before any shared deployment:

1. **Anyone can become "admin".** Registration is open, and the policy endpoint gives the tenant id `admin` access to every tenant's policy. Whoever registers `admin` first can put any customer into shadow mode, which turns off blocking.
2. **The live dashboard WebSocket has no auth** and streams every tenant's audit events to any client that connects.
3. **The semantic cache returns an answer before any detector runs**, writes no audit record, and stores responses with the real PII already restored.

The product's documentation also claims more than the code does. The MCP firewall, the tiered pipeline, Merkle audit, OPA and ONNX are described in `SENTINEL_NEW_CHANGES.md` but do not exist in this tree. For a company selling compliance, that gap is a business risk as well as an engineering one.

---

## 1. Current-state map

### 1.1 Tech stack

| Layer | What is used | Where |
|---|---|---|
| Language | Python ≥3.10 declared (local `.pyc` were built by 3.8; this machine has 3.11) | `pyproject.toml` |
| Core SDK deps | `httpx`, `pydantic` v2 | `pyproject.toml` |
| API | FastAPI + Uvicorn, OAuth2 password form, JWT (python-jose, HS256), passlib/bcrypt | `gateway/main.py`, `config.py` |
| Persistence | SQLAlchemy async: Postgres (asyncpg), SQLite (aiosqlite) or Supabase; stdlib `sqlite3` hash-chained store | `audit/models.py`, `core/store.py` |
| Cache / state | Redis with an in-memory fallback emulator | `storage/redis_client.py` |
| Streaming | Kafka (aiokafka, optional), WebSocket dashboard | `gateway/main.py:69-72,778` |
| ML (optional) | sentence-transformers, FAISS, spaCy, transformers/torch, detoxify | `[ml]` extra |
| Observability | Prometheus client mounted at `/metrics` | `gateway/main.py:91-99,177` |
| Billing | Stripe (`[full]` extra, `stripe_*` settings, `stripe_customer_id` column) | `config.py:68-70` |
| Endpoint agent | psutil, watchdog, `netsh advfirewall` via `subprocess` | `local_agent/*` |
| Tooling | pytest + pytest-asyncio, ruff, mypy, golden replay harness | `tests/`, `pyproject.toml` |

### 1.2 Technical scope (what the code actually contains)

| Component | Status in this tree | Notes |
|---|---|---|
| `sentinel.core` engine (events → detectors → aggregate → verdict → store/bus/response) | **Present, solid** | Pure aggregation, per-detector timeout, veto, shadow mode, dry-run actions with an approval gate for disruptive ones. |
| Reference + advanced detectors (LLM, web/WAF) | Present | Regex-based heuristics. |
| LLM gateway (`/v1/chat`, `/v1/screen`, `/v1/trust-score`, analytics, admin, WS) | Present, **imports 15 modules not in this tree** | See §1.3. |
| Endpoint agent (process, network, filesystem monitor, local firewall) | Present | Windows-centric. |
| Tiered pipeline, MCP wire firewall, Merkle audit, OPA/Rego, ONNX PromptGuard, OCSF, compliance reporter | **Documented only** | Described in `SENTINEL_NEW_CHANGES.md` §3.3–3.5; no code here. |

### 1.3 Completeness caveat

This is an *overlay*: it is meant to be dropped onto a base repo that is not here. These modules are imported but missing: `sentinel.sdk`, `sentinel.agents`, `sentinel.models`, `sentinel.ml`, `gateway/{auth,policy,rate_limiter,webhooks,feedback}.py`, `audit/{logger,kafka_layer}.py`, `consensus/{__init__,circuit_breaker}.py`, `storage/{faiss_manager,semantic_cache}.py`.
As a result, the tests and the gateway cannot run from this tree, and the findings that depend on those files (JWT validation, rate-limiter logic, `TenantCreate` validation, webhook signing) are **inferred from how the gateway calls them** and must be confirmed against the base repo.

### 1.4 Inferred business reach

- **Distribution:** public PyPI package (MIT), with GitHub and docs URLs under `sentinel-ai`. Anyone can install the SDK; the gateway is self-hosted or run as SaaS.
- **Model:** open-core. Free tier is `screen/trust_score/wrap`; Pro adds analytics, compliance export and a hosted dashboard (`__init__.py`), billed through Stripe. Multi-tenant by design (`tenant_id` on every row and route).
- **Market:** enterprise AI teams, with compliance language for HIPAA, GDPR, SOC 2, the EU AI Act and **India-specific** regulation (DPDP, RBI framework, Aadhaar/PAN detectors). That suggests an India-first fintech/enterprise go-to-market with global ambitions.
- **Second product line:** a desktop/endpoint security agent (JARVIS) that kills processes and writes OS firewall rules. That moves the product from middleware toward EDR, which brings a much higher liability profile.
- **Stage:** "Development Status :: 4 - Beta". Docs carry performance and accuracy claims (50× latency, <1.2% false-positive rate) that cannot be checked against this code.

### 1.5 Data sensitivity

| Data | Where it lives | Sensitivity | Current protection |
|---|---|---|---|
| Prompts and LLM responses (may hold PHI, PII, secrets, source code) | Request memory; **semantic cache (plaintext, PII restored)**; FAISS attack index (blocked prompts) | **Restricted** | Audit stores only a SHA-256 of the prompt (good). Cache and FAISS store raw text. |
| PII vault (token ↔ original value) | Request memory | Restricted | Never persisted (good). |
| Tenant credentials and email | `tenant_records` | Confidential | bcrypt hash; email is a unique, plaintext column. |
| Billing link | `stripe_customer_id` | Confidential | Plaintext. |
| Provider secrets (OpenAI, Stripe, Supabase service key, JWT secret) | `.env` / env vars | **Secret** | A default secret is rejected only when `ENVIRONMENT == "production"` exactly. |
| Audit and verdict trail | `audit_events`, `core/store.py` SQLite | Confidential, and compliance evidence | The gateway table has a nullable `signature`; only the core store is hash-chained. |
| Endpoint telemetry (process command lines, network connections, DNS cache, home-folder file paths) | Agent queue, `~/.sentinel/*` | **Restricted** (command lines often contain tokens) | Data directory is `chmod 0700` (`core/paths.py:40`). |

**Overall classification: high.** The gateway handles third parties' regulated data in transit, and the agent runs with admin rights on endpoints.

---

## 2. Findings

Severity: **Critical** = exploitable across tenants or able to disable protection · **High** = serious exposure or a blocker for scaling · **Medium** = correctness, operations or trust gap.

### Critical

| # | Finding | Evidence | Impact |
|---|---|---|---|
| C1 | **Magic `admin` tenant that anyone can claim.** `/auth/register` is open, and `update_policy` allows `tenant_id == "admin"` to edit any tenant's policy. | `gateway/main.py:254-269`, `:660` | An attacker who registers `admin` can set `shadow_mode=true` or raise thresholds for every customer, silently turning off blocking. |
| C2 | **WebSocket `/ws/dashboard` has no auth or tenant scoping** and broadcasts every audit event to every client. | `gateway/main.py:778-801` | Cross-tenant leak of request ids, scores, compliance tags and explanations, plus unbounded connections (memory DoS). |
| C3 | **The semantic cache short-circuits before screening.** A hit returns `ALLOW` with no detectors run, no audit write and no metrics. Responses are cached *after* PII is restored. | `gateway/main.py:316-323`, `:383` | Audit gaps (a compliance failure). A near-duplicate prompt receives another prompt's answer. Plaintext PII sits in Redis or process memory. |

### High: security

| # | Finding | Evidence |
|---|---|---|
| H1 | CORS is `*` **with credentials** in every environment not spelled exactly `production`, so `prod` or `staging` get a wildcard. | `gateway/main.py:167-175` |
| H2 | `/metrics` is unauthenticated and labelled by `tenant_id`. Anyone can enumerate customers and their traffic, and unbounded label cardinality can exhaust Prometheus. | `gateway/main.py:93,177-179` |
| H3 | `/v1/screen`, `/v1/trust-score`, `/auth/register` and `/auth/token` have no rate limit. The screening routes run 19 agents plus an ML model per call (cost and DoS amplification); the auth routes allow credential brute force. | `gateway/main.py:254,272,472,517` |
| H4 | The input limits `max_request_body_bytes` and `max_prompt_chars` are defined but **never enforced**. Normalisation base64-decodes and appends payloads, and some detector regexes use `.*?` with DOTALL across the whole text. | `config.py:104-105`; `gateway/main.py:207-239`; `detectors/advanced_llm.py:56,58` |
| H5 | Upstream exception text is returned to clients (`LLM call failed: {exc}`). `/docs` and `/redoc` are always exposed. | `gateway/main.py:833`, `:161-162` |
| H6 | JWTs use HS256 with a 24 h lifetime, and there is no revocation or rotation. Tenant identity *is* the login username, with no users, roles or API keys separate from tenants. | `config.py:32-34`, `gateway/main.py:277` |
| H7 | The endpoint firewall passes `ip` to `netsh remoteip=` with no `ipaddress` validation. A value of `any` or `0.0.0.0/0` blocks all inbound traffic. The blocklist JSON in `~` has no integrity check, so a local user can edit out blocks. | `local_agent/firewall.py:96-128,354-366` |

### High: architecture and scaling

| # | Finding | Evidence |
|---|---|---|
| A1 | **Process-local state.** WS clients, circuit breaker, agents and FAISS are module globals. The Redis fallback is *sticky*: one failed connect switches the process to in-memory storage until restart, which quietly splits rate limits, weights and counters per replica. Readiness then still reports Redis as healthy. | `gateway/main.py:103-110`; `storage/redis_client.py:339-366`; `gateway/main.py:756` |
| A2 | The provider is hard-coded to OpenAI, and the **router overrides the caller's model**. GDPR/DPDP-tagged traffic goes to `"gpt-4-0613-dpdp-compliant"`, a model that does not exist, on the same US endpoint. That is neither data residency nor a working request. | `gateway/main.py:369-378`, `:808-824` |
| A3 | Audit integrity is split. The gateway writes to `audit_events` with a nullable `signature`, while the tamper-evident chain exists only in `core/store.py`. The schema is created with `create_all` at boot even though Alembic is a dependency. | `audit/models.py:88`; `gateway/main.py:120-124` |
| A4 | Fire-and-forget background work (Kafka consumers, webhooks, cache writes, FAISS upserts) runs via `asyncio.create_task` with no supervision, retry or backpressure. Failures are lost, and tasks may be garbage-collected. | `gateway/main.py:137-138,383,386,445-456` |
| A5 | `/v1/analytics/timeseries` loads up to 7 days of rows into Python to bucket them, and the audit list uses OFFSET pagination. Both are O(n) per request as tenants grow. | `gateway/main.py:616-647,694-707` |
| A6 | `/v1/chat` is a 180-line handler that mixes the cache, scoring, routing, DLP, LLM call, explainability, audit and webhooks. The new `sentinel.core.SecurityEngine` is not used by the gateway; only `decide_llm_request` and `run_agents` were extracted. | `gateway/main.py:289-465` |

### Medium: correctness, operations and trust

| # | Finding | Evidence |
|---|---|---|
| M1 | Detector false positives that contradict the claimed <1.2% rate: `\bDAN\b` (case-insensitive, score 0.85) matches the name "Dan", the credit-card regex has no Luhn check, and the Aadhaar regex has no Verhoeff check (any 12 digits match). | `detectors/advanced_llm.py:102,182-183` |
| M2 | Timestamps are naive `datetime.utcnow` (deprecated in 3.12, and ambiguous across regions). | `audit/models.py:79`; `gateway/main.py:570,623,673` |
| M3 | The agent count is hard-coded to 19 in three places, and readiness fails if it differs, so adding or removing a detector breaks deploys. | `gateway/main.py:88,760`; `storage/redis_client.py:379`; `consensus/risk_aggregator.py:490` |
| M4 | Version and claim drift: 4.0.1 (package) vs 5.0.0 (gateway) vs 2.1.0-PROD (spec). "<72ms P99" vs "<35 ms". Python 3.8 bytecode against a ≥3.10 requirement. | `pyproject.toml`; `gateway/main.py:158`; `__init__.py:6` |
| M5 | Spec–code gap. The MCP firewall, SSRF guard, Merkle proofs, OPA, ONNX, OCSF and EU AI Act reporting are described as shipped but are absent here. The impact table (§5 of the spec) has no linked benchmark. | `SENTINEL_NEW_CHANGES.md` |
| M6 | No CI config, lockfile, SBOM, dependency pinning or container image in this tree. Optional extras pull torch and transformers with only floor versions. | `pyproject.toml` |

### Strengths to keep

- `sentinel.core` design: pure `compute_aggregate`, per-detector timeout and isolation that reports `degraded` instead of failing, explicit veto, `fail_closed_kinds`.
- Response safety rails: dry-run by default, shadow mode never executes, disruptive actions need `approve()`.
- `LocalEventStore`: HMAC hash chain, hashes prompts by default, WAL mode, and a documented limitation (tail truncation).
- `yaml.safe_load` for policies; `subprocess.run` with an argument list (no shell); `0700` on the data directory.
- Contract tests for the public API and a golden replay harness for gateway behaviour.

---

## 3. Upgrade plan

### Phase 0: stop the bleeding (week 1, before any shared or SaaS deployment)

1. **Remove the `admin` magic string (C1).** Add an `is_admin`/role column, set only by a CLI or migration and never through `/auth/register`. Reserve tenant ids (`admin`, `root`, `system`, …) in `TenantCreate`. Audit-log every policy change with actor, before and after.
2. **Authenticate and scope the WebSocket (C2).** Require a JWT (subprotocol or first message), filter broadcasts by `tenant_id`, and cap connections per tenant and globally.
3. **Move the semantic cache behind screening (C3).** Run Tier-1 detectors and write an audit record on every hit, or disable the cache. Cache the *tokenized* response and detokenize per request. Key it by tenant plus model plus exact system prompt, and give it a TTL.
4. **Enforce input limits (H4).** Add an ASGI body-size limit plus `max_prompt_chars` validation on `ChatRequest`, cap the base64 decode at N bytes and depth 1, and bound the DOTALL regex spans.
5. **Fail closed on configuration (H1, H5).** Use an `Environment` enum, treat anything that is not `development` as strict, CORS from an allow-list only, `/docs` off outside dev, and generic 5xx messages (log the detail with a request id).
6. **Lock down `/metrics` (H2).** Serve it on an internal port or behind a token, and drop the `tenant_id` label (use a bounded plan or tier label instead).

### Phase 1: harden identity, abuse controls and the agent (weeks 2–4)

1. **Identity model (H6).** Separate *tenant* from *user*. Add hashed per-tenant API keys with scopes for SDK traffic. Use short-lived access tokens (≤15 min) with refresh, or move to RS256/EdDSA with `kid` rotation, plus a revocation list in Redis.
2. **Rate limiting everywhere (H3).** One middleware keyed by API key, tenant and IP, with stricter buckets on auth routes and on the expensive screening routes. Add account lockout or backoff on failed logins.
3. **Secrets.** Load from a secrets manager or Docker/K8s secrets. Refuse to boot with a default `SECRET_KEY` unless in `development`. Add a secret-scanning pre-commit hook.
4. **Endpoint agent (H7).** Validate IP, CIDR and port with `ipaddress`, refuse `any` and broad ranges, and keep a deny-list of management IPs. HMAC-sign the blocklist file with a key in Windows DPAPI. Route all disruptive actions through `ResponseEngine.approve()`. Sign the agent binary.
5. **Detector quality (M1).** Add Luhn and Verhoeff validation, context-aware DAN matching, and a labelled false-positive/false-negative corpus in CI that gates merges on precision and recall per detector.

### Phase 2: architecture for horizontal scale (days 30–90)

1. **Converge on `sentinel.core` (A6).** Make the gateway a thin adapter: `ChatRequest → SecurityEvent → SecurityEngine.submit() → Verdict`. Split `/v1/chat` into middleware (auth, limits), a `ScreeningService`, an `LLMProxyService` and an `AuditService`. The golden harness protects behaviour during the refactor.
2. **Stateless replicas (A1).** Redis becomes a required dependency in server mode, and the in-memory fallback is allowed only with `--local`. Make the fallback non-sticky with reconnect and backoff, and make readiness report `redis: degraded` when in fallback. Move WS fan-out to Redis pub/sub or Kafka, and keep the circuit breaker's state in Redis.
3. **Provider abstraction and residency (A2).** Add a `Provider` interface (OpenAI, Anthropic, Azure OpenAI, Bedrock, Vertex, self-hosted) with per-tenant config. Stop overriding the caller's model unless a tenant policy says so. Implement residency as *routing to a region-pinned endpoint the tenant configured*, never by model name.
4. **Durable async work (A4).** Use an outbox table for audit events and webhooks with a supervised worker, retries and a dead-letter queue. Sign webhooks with HMAC and a timestamp. Keep strong references to tasks and add graceful drain on shutdown.
5. **Data layer (A3, A5).** Use Alembic migrations only. Move timeseries aggregation into SQL (`date_trunc`/`GROUP BY`) or a rollup table, use keyset pagination for audit, and partition `audit_events` by month (Postgres). Use timezone-aware timestamps (M2).
6. **Dynamic detector registry (M3).** Readiness checks "≥1 healthy detector per required category" instead of `== 19`, and weights are seeded from the registry.

### Phase 3: evidence, compliance and supply chain (one quarter)

1. **One tamper-evident audit path.** Every gateway verdict goes through the HMAC chain (`LocalEventStore` logic ported to Postgres), with the chain head periodically anchored to external WORM storage (S3 Object Lock). Make `signature` NOT NULL. This makes the "legally tamper-evident" claim true.
2. **Data governance.** Document retention per data class (§1.5), encrypt PII-bearing columns at the field level, and build tenant data export and delete (GDPR/DPDP rights). Make the FAISS attack index opt-in per tenant and store embeddings only, never raw prompts. Redact command lines in endpoint telemetry.
3. **Supply chain (M6).** Add a lockfile (`uv`/`pip-tools`), Dependabot, `pip-audit` and `bandit` in CI, a CycloneDX SBOM per release, PyPI Trusted Publishing with Sigstore attestations, and a minimal non-root container image.
4. **Close the claims gap (M4, M5).** Mark each feature in the spec as *Shipped*, *Beta* or *Roadmap*. Publish a reproducible benchmark (latency p50/p95/p99, FPR and recall on a named dataset) and link every number in the impact table to it. Use a single version source (`importlib.metadata`).
5. **Observability and operations.** OpenTelemetry traces across screening, LLM and audit; SLOs on screening p99 and on audit-write success; an incident runbook; and a threat model (STRIDE) for the gateway and the agent, reviewed every quarter.

### Suggested sequencing and exit criteria

| Phase | Exit criteria |
|---|---|
| 0 | No unauthenticated route returns tenant data. Every `/v1/chat` response has an audit row. Fuzzing with 10 MB bodies is rejected at the edge. |
| 1 | API keys in use by the SDK. Rate limits verified under load. Agent rejects invalid firewall targets. FP/FN corpus gating CI. |
| 2 | 3+ stateless replicas behind a load balancer pass the golden harness. Losing Redis degrades visibly instead of silently. Two LLM providers are live. |
| 3 | Chain verification job green. SBOM and signed releases. Every public performance or compliance claim links to evidence. |

---

## 4. Open questions for the team

1. Where is the base repo, so that the inferred findings (auth, rate limiter, `TenantCreate`, webhooks, semantic cache keying) can be confirmed?
2. Is the hosted SaaS live with real tenants today? If so, Phase 0 items C1–C3 are an incident, not a backlog.
3. Is the JARVIS endpoint agent part of the same commercial offering? It changes the liability, signing and update-channel requirements considerably.
4. Which compliance frameworks are contractual commitments now, and which are marketing positioning?
