# Sentinel SDK architecture and migration

**Decision** • Keep detection in one Rust engine. Put business authorization and delivery in the application that has verified records and owns the credentials. Keep management functions out of the embedded SDK. The first release workflow covers one document, one verified mailbox, one attempt per job.

[Validation](SDK_VALIDATION.md) · [Install and API](../sdk/standalone/README.md)

## 1. What runs today

```mermaid
flowchart TB
  subgraph Existing["Existing Guard processes"]
    MCP["stdio MCP proxy"] --> Proto["sentinel-proto"]
    UI["Console and HTTP API"] --> Sessions["Host session cache"]
    LLM["Model API proxy"] --> Sessions
    Sessions --> Shared["sentinel-sdk Rust Session"]
    UI --> Disk["Local policy, pins and approvals"]
    Sessions --> Ledger["Best-effort HMAC audit"]
    MCP --> Ledger
  end
  subgraph App["Embedded application"]
    Model["Untrusted model proposal"] --> Gate["Outbox.dispatch"]
    Records["Host job, current contact and file bytes"] --> Gate
    Gate --> Bind["PyO3 Inspector"]
    Bind --> Shared
    Gate --> Journal["Local SQLite job journal"]
    Gate --> Adapter["Trusted single-recipient adapter"]
  end
  Shared --> Proto
  Proto --> Rules["sentinel-engine"]
  Rules --> Store["Host-selected store"]
```

Arrows into shared code show dependency, not shared memory. The wheel opens no listener and starts no Guard subprocess. An embedded `Session` has its own `MemoryStore`. The console and model proxy use `FileStore` and a bounded session cache in their respective processes. The stdio wrapper creates a separate engine per wrapped server process; wrappers of one client share their taint history through a local file. A host that needs cross-tool reasoning uses one embedded session across the relevant servers for a single run.

| Boundary | Code and responsibility | Key constraint |
|---|---|---|
| Protocol | [sentinel-proto](../crates/sentinel-proto/src/lib.rs) normalizes bounded JSON-RPC into AgentEvent. | Only observed traffic is covered. Unknown wire operations are not application authorization. |
| Detection | [sentinel-engine](../crates/sentinel-engine/src/engine.rs) scans text and arguments, tracks pins, capabilities, prior reads and repeated calls, then applies policy. | Capability guesses and remembered lines are signals. They cannot prove ownership or detect every transformation. |
| Shared inspection | [sentinel-sdk](../crates/sentinel-sdk/src/lib.rs) maps SDK events to the same normalizer and engine. It keys correlations by server and call. Stale results still receive untrusted inspection. | Session holds up to 1,024 call mappings before clearing. Set conversation lifetimes. Keep server names stable and host supplied. This is neither authentication nor a tenant database. |
| Existing adapters | [Guard sessions](../crates/sentinel-guard/src/sessions.rs) manage lifecycle, optional ML, files and logging. [Old Python client](../sdk/python) retains HTTP and administration. | Cache eviction after 64 sessions and process restart can lose history. Inspection and administration use different tokens. Never hand the admin token to model-controlled code. |
| Embedded adapter | [PyO3](../sdk/standalone/src/lib.rs) plus [Python Session](../sdk/standalone/python/sentinel_sdk/inspection.py) exposes local inspection without the UI. | Session-local pins and rules only. No disk policy, HMAC ledger, approvals UI, classifier, process sandbox or management API in the wheel. |
| Document authorization | [release.py](../sdk/standalone/python/sentinel_sdk/release.py) binds job, client, recipient, document reference, bytes and expiry, then consults Rust and reserves the job. | Only protects calls routed through this executor. No broad email tool or arbitrary free text should accompany it. |

## 2. The two permissions are different

**Legacy Guard call approval** allows one matching held retry keyed by server ID, tool and canonical JSON arguments. The file store consumes the grant under its write lock and requires a successful write. Shadow mode leaves a grant alone. A denial remains a denial. If consumption succeeds and the process crashes before delivery, the grant is spent. The key includes the session, and a grant lapses after 15 minutes. Grants from older versions are dropped. Definition approval still accepts a new pin until it changes. This is a convenience feature for one local user.

**Document approval** is created inside trusted host code. It has an explicit expiration and a hash over a versioned tuple including the exact address and content digest. No Guard approval or detector override can waive a failed job check. The hash compares two snapshots, it does not authenticate their issuer. Never deserialize an approval from a model, a URL, or an untrusted client. The API intentionally refuses additional model parameters. `authorize` records a decision already made by the host. It cannot decide entitlement on its own.

## 3. Execution and failures

```mermaid
sequenceDiagram
  participant H as Trusted host
  participant M as Model
  participant S as Release executor
  participant R as Rust inspector
  participant D as SQLite
  participant P as Adapter
  H->>H: Verify entitlement and approve immutable snapshot
  H->>M: Offer a document reference
  M-->>S: Propose document reference only
  S->>H: Resolve current rights and records for trusted job
  H-->>S: Recipient and immutable document bytes
  S->>S: Require exact scope, reference, hash and expiry
  S->>R: Inspect send_email metadata in the same run
  R-->>S: Allow, flag, hold or deny
  S->>D: On allow or flag, reserve unique job and commit
  S->>P: On successful reservation, pass key, recipient and exact bytes
  P-->>S: Acknowledge or fail
  S->>D: Persist accepted or unknown
```

1. Obtain the work order from the host, the recipient from a verified contact record and an immutable version from storage. Reject missing data. Never populate a record's client ID from the request just to make the comparison pass.
2. The resolver must enforce current access, revocation and record identity at dispatch time. A changed record requires a fresh approval. There is still a race between that read and a change at the provider. A later production connector should use version preconditions and check revocation at the credential boundary.
3. A wrong proposal, mixed scope, changed snapshot, expired approval, detector hold or denial, malformed event or failed database reservation stops before the adapter. A preflight failure creates no receipt. Record its reason separately in a trusted host if required. No raw mail or attachment bytes belong in diagnostics.
4. The database uses a key derived from workspace and job, independent of recipient, model conversation or retry ID. A short SQLite write transaction checks expiry and inserts a unique row. The transaction ends before any external work. Never use an ephemeral database, a file copied per worker or a network filesystem as a shared production journal.
5. The adapter is synchronous and trusted. Accept only the provided immutable bytes. Do not recompute a path, accept additional headers, add blind copies, retry internally without provider support, or feed provider response text to the model. A positive acknowledgement means adapter acceptance. The prototype has an in-memory MIME example, no live provider.

| State | Meaning | Permitted next action |
|---|---|---|
| No row | No reservation in this intact journal | Resolve and validate. A missing, replaced or restored journal is an operational incident. |
| `started` | Reservation committed. The adapter may be running, may have completed or may never have run. | Stop new attempts. Wait for the worker to terminate and check provider evidence. |
| `unknown` | Timeout, adapter exception or missing positive acknowledgement | Look up the stable key at the provider. Never infer failure from a timeout. |
| `accepted` | Adapter acknowledged and the journal update committed | Closed. Confirm final delivery separately if necessary. |
| `confirmed` or `closed` | An authorized operator resolved an ambiguous outcome as accepted or unaccepted | Terminal. An approved replacement requires a deliberate new job. |

The local guarantee is **at most one attempt through this adapter per job while all workers share the intact database**. Network delivery can still be lost, duplicated downstream or unresolved. Restoring an old database, resetting a job ID or using another channel breaks that guarantee. Treat the SQLite journal as sensitive operational state. It is not a signed compliance log.

## 4. Target organizational design

```mermaid
flowchart LR
  subgraph Planning["Agent environment without sending credentials"]
    Agent["Agent"] --> Intent["Propose document handle"]
  end
  subgraph Authority["Customer trust boundary"]
    Identity["Identity and job records"] --> Issuer["Approval service"]
    Issuer --> Grants["Versioned grants with expiry and revocation"]
    Intent --> Worker["Isolated release worker"]
    Grants --> Worker
    Directory["Verified contact directory"] --> Worker
    Object["Versioned object storage"] --> Worker
    Worker --> DB["Tenant-scoped transactional journal"]
    Worker --> Mail["Restricted mail adapter"]
    DB --> Evidence["Minimized audit export"]
    Mail --> Reconcile["Provider outcome lookup"]
    Reconcile --> DB
  end
```

Everything in this diagram beyond the local checks is proposed. Begin with one self-hosted worker per tenant. Move to shared infrastructure only when isolation has been tested independently.

| Concern | Solo deployment | Team production requirement |
|---|---|---|
| Identity | Trusted local host and explicit operator action | Authenticate user and workload separately. Derive tenant and job server-side. Bind approvals to actor, audience, purpose, version, expiry and policy revision. Separate reviewer from executor for sensitive classes. |
| Isolation | Only use embedded mode with trusted application code. Keep sending credentials out of model tools. | Separate process and service identity with restricted outbound access. Enforce per-tenant storage permissions and database row isolation. Avoid arbitrary code execution in that worker. |
| State | Local SQLite, persistent path, one host. Approvals can be signed (shared key) and revoked until the job is attempted. | Transactional store with unique workspace/job key, revocable approval records, a durable work queue and provider-aware recovery. Never release uncertain reservations on a timer. |
| Evidence | Local receipt plus explicit error codes | Append lifecycle events with actor, policy revision, safe references and reconciliation result. Send to a separately administered sink. Define retention and deletion. Test restore and replay before enabling sends. |
| Reliability | Manual lookup and close, a list of unresolved jobs and an emergency stop shared by all workers on the journal | Independent provider confirmation, authenticated callbacks, duplicate callback handling, emergency stop, operational owner and an unresolved-job queue. |
| Rollout | Synthetic data and local preview | Observe without send authority, compare to verified outcomes, sandbox test, supervise capped rollout, disable the credential on rollback. Keep manual operations available. |

A host with an unrestricted shell, direct mail credentials or incorrectly labeled source records can bypass these controls. Untrusted code inside the same process can modify Python state. The SDK cannot validate document semantics, verify a mailbox owner, stop forwarding after receipt or prove isolation from another tenant. The [existing Guard threat model](THREAT_MODEL.md) describes some proposed controls. Do not treat it as evidence of implementation.

## 5. Migration choices

- Existing `sentinel_guard.Client` users may keep HTTP inspection and administration. Recheck any scripts that depended on permanent call approvals or sent invalid arguments. A missing or invalid API verdict now raises an error. Update custom Rust stores to implement `take_call_approval` atomically.
- Use `sentinel_sdk.Session` for in-process checks. Supply tool and server names, pass the same call ID to result inspection and reject holds in host code. Re-register trusted tools after every new session. Never assume historical pins migrated from the daemon.
- For the document workflow, retire broad send permissions for that agent. Expose a single function taking only a document reference. Put the application-owned approval, resolver, session, persistent outbox and adapter in its closure. Run the offline matrix against staging records before any live grant.
- The legacy root `sentinel/` Python gateway remains frozen. The wheel does not depend on it. Keep CLI and SDK versions separate, run both test suites, and release source plus platform wheels through an authenticated build pipeline after pilot validation.
