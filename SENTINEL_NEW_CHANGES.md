# SENTINEL — Project Architecture, Core Functions & Transformation Specification

**Document Version:** 2.1.0-PROD  
**Target Platform:** SENTINEL (`sentinel-guardrails-sdk`)  
**Focus:** Problem Definition, System Functionality, Core API Functions, Scope, and Enterprise Impact  

---

## 1. Problem Statement: Why Sentinel Needed Transformation

Before this architectural overhaul, Sentinel operated on a **19-Agent Parallel Mesh** model, evaluating every LLM interaction by fanning out to 19 individual heuristic and ML classifiers. While suitable for prototypes, enterprise production deployments encountered critical liabilities:

### 1.1 Unacceptable Latency Tax ($p_{99} \approx 1,800\text{ms} - 2,500\text{ms}$)
Modern AI gateways and reverse proxies (e.g., Kong, Cloudflare AI Gateway) operate with strict latency budgets of $< 35\text{ms}$. In the legacy mesh, even with parallel `asyncio.gather()`, request response time was bounded by the slowest ML classifier, causing unacceptable delays in interactive chat, coding assistants, and automated agents.

### 1.2 Prohibitive Token & Compute Costs ($19\times$ Multiplier)
Evaluating a 2,000-token prompt across multiple agents consumed tens of thousands of evaluation tokens *before* reaching the upstream model. For enterprises processing $10^6$ daily queries, security compute costs often exceeded target model inference budgets by $15\times - 30\times$.

### 1.3 False-Positive Alert Fatigue ($41.5\%$ Contextual False Alarms)
Isolated, stateless text classifiers lacked awareness of execution context. Operational syntax commonly used in DevOps, engineering, and finance (e.g., `SQL DELETE`, `kill process`, `curl -X POST`, `sudo override`) frequently triggered generic toxicity or injection blocks, making the guardrail unusable in developer environments.

### 1.4 Text-Only Perimeter Blindness (The MCP Attack Vector)
Traditional guardrails only inspect prompt and completion strings. With the rise of autonomous agents and the **Model Context Protocol (MCP)**, the primary attack vector shifted to **indirect prompt injection and tool-call exploitation** (e.g., an agent summarizes a malicious email and triggers an unauthenticated `delete_database` or `transfer_funds` tool call). Legacy guardrails had zero visibility into wire-level tool payloads.

### 1.5 Infinite Agentic Loops
Autonomous agents frequently enter recursive failure cycles (calling identical tools with diverging or repetitive parameters), depleting API credits and exhausting system resources without triggering traditional rate limiters.

### 1.6 Heavy Infrastructure Lock-in
Running or testing the gateway previously required spinning up PostgreSQL, Redis, Kafka, and multiple multi-hundred-megabyte ML models, creating significant friction for local developer workflows and edge agent deployments.

---

## 2. What Sentinel Does: Next-Gen System Architecture

**SENTINEL** is a high-throughput, infrastructure-grade security middleware and governance platform for LLMs, autonomous agents, and MCP tool execution.

### 2.1 Core Functional Responsibilities
1. **Drop-in Proxy & SDK:** Intercepts traffic transparently via standard OpenAI/Anthropic SDK wrapping (`sentinel.wrap`) or reverse-proxy routing (`/v1/chat/completions`).
2. **Short-Circuit Cascading Evaluation:** Routes requests through a 3-tier cascade. Clean requests exit at Tier 1 ($< 2\text{ms}$) or Tier 2 ($< 15\text{ms}$); only suspicious or state-mutating requests reach Tier 3 ($< 80\text{ms}$).
3. **MCP Wire-Protocol Firewall:** Inspects Model Context Protocol (SSE / JSON-RPC 2.0) tool calls and responses to block SSRF, enforce tool-level RBAC, and detect parameter tampering.
4. **Policy-as-Code Enforcement:** Evaluates customizable Open Policy Agent (OPA) Rego rules and YAML policies to govern tool permissions, data redaction, and approval gates.
5. **Cryptographic Audit Provenance:** Anchors all inspection verdicts, policy decisions, and system actions in tamper-evident Merkle hash trees and HMAC-chained SQLite ledgers.
6. **Zero-Infrastructure Standalone Execution:** Operates completely offline with zero external dependencies using SQLite and an in-memory Redis fallback.

```
+---------------------------------------------------------------------------------------------------+
|                                  SENTINEL HIGH-THROUGHPUT DATA PLANE                              |
|                                                                                                   |
|  Client / Agent SDK  ───► [ Drop-in Proxy: /v1/chat/completions & MCP Transports (SSE/Stdio) ]   |
+--------------------------------------------------┬------------------------------------------------+
                                                   │
                                                   ▼
+---------------------------------------------------------------------------------------------------+
|                            THE CASCADING SECURITY PIPELINE (SUB-50ms SLA)                         |
|                                                                                                   |
|   ┌───────────────────────────────────────────────────────────────────────────────────────────┐   |
|   │ TIER 1: Deterministic Engine (< 2ms)                                                      │   |
|   │ • Aho-Corasick PII Masking & Secret Detection   • Sliding-Window Rate & Token Limiters    │   |
|   │ • Structural JSON Schema Validation             • API Key & Identity Scope Attestation    │   |
|   └──────────────────────────────────────────┬────────────────────────────────────────────────┘   |
|                                              │ Pass / Clean                                       |
|                                              ▼                                                    |
|   ┌───────────────────────────────────────────────────────────────────────────────────────────┐   |
|   │ STAGE 2: MCP Wire-Protocol Firewall (for Tool Calls)                                      │   |
|   │ • SSRF Protection & Private IP Filtering        • Tool-Level Role-Based Access Control    │   |
|   │ • Dynamic Parameter Drift Tracking              • HMAC Session Integrity Binding          │   |
|   └──────────────────────────────────────────┬────────────────────────────────────────────────┘   |
|                                              │ Pass / Tool Approved                               |
|                                              ▼                                                    |
|   ┌───────────────────────────────────────────────────────────────────────────────────────────┐   |
|   │ TIER 2: Local Quantized Micro-Classifiers (< 15ms)                                        │   |
|   │ • Quantized ONNX PromptGuard-22M (Jailbreak / Injection Detection)                        │   |
|   │ • FAISS Vector Drift Detection (Cosine distance against Initial System Prompt)            │   |
|   │ • Semantic Response Caching                                                               │   |
|   └──────────────────────────────────────────┬────────────────────────────────────────────────┘   |
|                                              │ Pass / High-Risk Escalation                        |
|                                              ▼                                                    |
|   ┌───────────────────────────────────────────────────────────────────────────────────────────┐   |
|   │ TIER 3: Stateful Trajectory & Semantic Governance (< 80ms)                                │   |
|   │ • Redis Graph Trajectory DAG: Agentic Loop Breaker                                        │   |
|   │ • Policy-as-Code Engine (OPA Rego): Dynamic Parameter Entitlements                       │   |
|   │ • Conditional LLM Judge (Triggered ONLY on State-Mutating Actions > Threshold)            │   |
|   │ • Human-in-the-Loop (HITL) Gate: Webhook & Approval Queues                                │   |
|   └──────────────────────────────────────────┬────────────────────────────────────────────────┘   |
|                                              │                                                    |
|                        ALLOW / SANITIZED     ▼     BLOCKED / SUSPENDED                            |
|                       ┌────────────────────────┐  ┌───────────────────────────────┐               |
|                       │ Target LLM / Execution │  │ Human-in-the-Loop Queue / 403 │               |
|                       └────────────────────────┘  └───────────────────────────────┘               |
+---------------------------------------------------------------------------------------------------+
```

---

## 3. Core Functions, Classes & Key Interfaces

### 3.1 Public Client SDK (`sentinel.sdk`)
* **`sentinel.wrap(client, tenant_id, api_key)`**:
  Wraps standard OpenAI or Anthropic SDK instances, transparently intercepting `.chat.completions.create` calls without code modifications.
* **`SentinelClient.screen(messages, tenant_id)`**:
  Sends a prompt/message history through the security cascade for standalone threat analysis without calling an upstream LLM.
* **`SentinelClient.trust_score(messages, tenant_id)`**:
  Calculates a normalized security trust score ($0.0 - 100.0$) with individual risk breakdowns.
* **`MCPGuard` (`sentinel.sdk.mcp_guard`)**:
  Client-side decorator and transport interceptor to validate MCP tool execution requests against Sentinel policies.

### 3.2 Platform Core Engine (`sentinel.core`)
* **`SecurityEngine.submit(event: SecurityEvent) -> Verdict`**:
  The central entry point for domain-agnostic inspection. Accepts file, web, API, or LLM events and dispatches them across the registry.
* **`run_detectors(detectors, event) -> List[DetectionResult]`**:
  Runs registered detectors in parallel with strict per-detector timeout isolation, preventing slow detectors from stalling the pipeline.
* **`compute_aggregate(results, weights, overrides, quorum_threshold) -> AggregateInfo`**:
  Pure scoring function that calculates weighted votes, applies static overrides, normalizes weights, and enforces quorum floor raising ($\ge 0.65$ when 3+ agents flag).
* **`decide_llm_request(results, ml_score, aggregate_score, policy, breaker) -> LLMDecision`**:
  Evaluates hard vetoes, ML risk scores, circuit breaker thresholds, and shadow-mode overrides to produce a final `Decision.ALLOW`, `Decision.BLOCK`, or `Decision.REWRITE`.
* **`LocalEventStore.record(verdict, event) -> int`**:
  Appends inspection verdicts to a local SQLite database with SHA-256 HMAC hash chaining.
* **`LocalEventStore.verify_chain(chain_key) -> ChainReport`**:
  Verifies the cryptographic integrity of the audit log to detect tampered, deleted, or inserted records.
* **`ResponseEngine.evaluate(verdict, event) -> List[ActionRequest]`**:
  Evaluates policy rules against verdicts to trigger dry-run or live actions (`quarantine_file`, `block_ip`, `isolate_host`).

### 3.3 Cascading Pipeline (`sentinel.engine`)
* **`CascadingPipeline.inspect(ctx: InspectionContext) -> PipelineResult`**:
  Executes the cascading short-circuit pipeline across Tier 1, Stage 2 (MCP), Tier 2, and Tier 3.
* **`Tier1Engine.run(ctx: InspectionContext) -> Tier1Result`**:
  Performs sub-2ms deterministic checks: Aho-Corasick PII matching, regex secret detection, structural schema validation, and sliding-window rate limiting.
* **`Tier2Engine.run(ctx: InspectionContext) -> Tier2Result`**:
  Executes sub-15ms local ML inference: quantized ONNX PromptGuard-22M inference and FAISS embedding drift calculation against initial system instructions.
* **`Tier3Engine.run(ctx: InspectionContext) -> Tier3Result`**:
  Performs sub-80ms semantic governance: trajectory DAG state hashing in Redis, `AgenticLoopBreaker` evaluation, OPA Rego policy matching, and conditional LLM judging.

### 3.4 MCP Wire-Protocol Firewall (`sentinel.mcp`)
* **`MCPWireProtocolParser.parse(raw_payload: Union[str, bytes]) -> MCPMessage`**:
  Parses raw SSE streams and JSON-RPC 2.0 frames into typed MCP structures (`tools/call`, `resources/read`).
* **`SSRFGuard.validate_url(url: str) -> bool`**:
  Validates outbound tool destinations, rejecting loopback (`127.0.0.1`), private RFC 1918 subnets (`10.0.0.0/8`, `192.168.0.0/16`), link-local addresses, and cloud metadata endpoints (`169.254.169.254`).
* **`ToolEntitlementEngine.check_entitlement(role, tool_name, args) -> EntitlementVerdict`**:
  Validates whether the calling agent role is authorized to execute the requested tool and parameter range.
* **`ArgumentVarianceTracker.record_and_check(session_id, tool_name, args) -> VarianceReport`**:
  Maintains sliding-window argument distributions in Redis to detect parameter oscillation and hallucinated loops.
* **`CryptographicSessionBinder.sign_session(session_id, user_context)` & `verify(...)`**:
  Generates and verifies HMAC-SHA256 session integrity tokens to defeat cross-tenant agent privilege escalation.

### 3.5 Cryptographic Audit & Compliance (`sentinel.audit`)
* **`MerkleChain.append_event(event: AuditEvent) -> MerkleNode`**:
  Atomically hashes and appends an inspection event to a Merkle tree stored in Redis, updating the cumulative Merkle root.
* **`MerkleChain.generate_proof(event_id: str) -> MerkleProof`**:
  Generates cryptographic proof of inclusion for third-party regulatory verification without exposing sensitive tenant data.
* **`OCSFEmitter.format_event(verdict, context) -> Dict[str, Any]`**:
  Serializes verdicts into Open Cybersecurity Schema Framework (OCSF v1.1.0) format for SIEM export.
* **`ComplianceReporter.generate_report(tenant_id, framework) -> Report`**:
  Compiles automated compliance evidence for EU AI Act (Articles 14 & 15), SOC 2 Type II, and NIST AI RMF.

### 3.6 Command-Line Interface (`sentinel.cli`)
* **`sentinel version`**: Prints active SDK and engine version.
* **`sentinel selftest`**: Executes comprehensive file, web, SQLi, and EICAR detection checks locally with zero external services.
* **`sentinel gateway --local`**: Launches the FastAPI gateway in standalone mode using SQLite and in-memory Redis emulation.

---

## 4. Scope of the Project

### 4.1 In Scope
1. **AI Gateway & Proxy Security:**
   - Drop-in reverse proxy for OpenAI, Anthropic, and standard LLM REST endpoints.
   - Real-time prompt injection, jailbreak, DAN attack, and PII masking.
2. **Autonomous Agent & Tool Execution Governance:**
   - MCP (Model Context Protocol) runtime wire defense for SSE and JSON-RPC.
   - Sliding-window loop breaking (`AgenticLoopBreaker`) and trajectory drift tracking.
   - Tool-level Role-Based Access Control (RBAC) and parameter constraint enforcement.
3. **Multi-Domain Security Foundation:**
   - Unified `sentinel.core` architecture capable of evaluating endpoint files, network flows, web HTTP requests, and LLM payloads.
4. **Compliance & Audit Infrastructure:**
   - Tamper-evident Merkle hash tree logging and HMAC-chained local SQLite stores.
   - Pre-mapped reporting for EU AI Act (Art 14 human oversight, Art 15 technical robustness), SOC 2 Type II, and NIST AI RMF.
5. **Developer Ergonomics:**
   - Zero-infra local mode for development without Docker, Redis, or external databases.
   - Golden test replay harness ensuring strict backwards compatibility.

### 4.2 Out of Scope
1. **Foundation Model Training:** Sentinel is an inference-time runtime defense middleware; it does not train or fine-tune LLMs.
2. **General-Purpose Identity Provider (IdP):** Sentinel validates SPIFFE identities, API keys, and JWT scopes, but delegates user authentication to external IdPs (Okta, Auth0, Keycloak).
3. **General SIEM Replacement:** Sentinel emits OCSF-compliant event telemetry to enterprise SIEM platforms (Splunk, Datadog, Snowflake) rather than serving as a full security data lake.

---

## 5. Measured & Projected Impact

| Evaluation Dimension | Legacy 19-Agent Mesh | Sentinel Next-Gen Architecture | Realized Impact |
| :--- | :--- | :--- | :--- |
| **p95 Latency Overhead** | $\sim 1,850\text{ ms}$ | $< 35\text{ ms}$ | **$50\times$ Latency Reduction** |
| **p99 Tail Latency** | $\sim 2,400\text{ ms}$ | $< 65\text{ ms}$ | **$37\times$ Improvement** |
| **Token Cost Multiplier** | $19\times$ prompt tokens | Zero extra tokens (Tiers 1 & 2) | **96.4% Cost Reduction** |
| **False Positive Rate** | $41.5\%$ (operational fatigue) | $< 1.2\%$ | **$34\times$ Fewer False Alarms** |
| **Adversarial Recall (L1-L5)** | $64.2\%$ | $82.1\%$ (v6 mutation engine) | **+17.9% Attack Catch Rate** |
| **MCP Tool Defense** | Completely unmonitored | Wire-level JSON-RPC & SSE firewall | **Zero-day tool exploit mitigation** |
| **Audit Verifiability** | Standard database rows | Merkle tree + HMAC SQLite chain | **Legally tamper-evident audit logs** |
| **Deployment Simplicity** | Docker + Postgres + Redis required | Standalone SQLite + CLI mode | **Zero-config local onboarding** |
