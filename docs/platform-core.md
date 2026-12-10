# SENTINEL platform core (v4.1 foundation)

`sentinel.core` is the domain-agnostic detection engine that the AI guardrail gateway,
the web (WAF/API) layer, the endpoint agent and the network sensor all share.
It needs only `pydantic` — `pip install sentinel-guardrails-sdk` is enough to use it.

```
SecurityEvent ─► DetectorRegistry ─► run_detectors (parallel, timeout, isolated)
                                            │
                      compute_aggregate (weighted vote + quorum) ─► veto / thresholds
                                            │                        └─ shadow mode
                                         Verdict ─► LocalEventStore (hash-chained SQLite)
                                            │     ─► EventBus ─► dashboard / notifiers
                                            └────► ResponseEngine (policy rules → actions)
```

## Try it

    sentinel selftest            # file + web events through the whole engine, no services needed
    sentinel gateway --local     # LLM gateway on SQLite, no Postgres/Redis/Kafka (needs [local] extra)

## Write a detector

```python
from sentinel.core import Detector, DetectorRegistry, EventKind, SecurityEngine, SecurityEvent

class SuspiciousExtension(Detector):
    name, domain = "SuspiciousExtension", "endpoint"
    kinds = frozenset({EventKind.FILE})

    async def analyze(self, event: SecurityEvent):
        path = str(event.payload.get("path", "")).lower()
        if path.endswith((".scr", ".pif")):
            return self.result(0.8, reason="executable disguised as screensaver")
        return self.result(0.0)

engine = SecurityEngine(DetectorRegistry([SuspiciousExtension()]))
verdict = await engine.submit(SecurityEvent(kind=EventKind.FILE, payload={"path": "C:/x/invoice.scr"}))
```

Return `veto=True` for indicators that are certain (known-bad hash): a veto blocks regardless of
the aggregate score. A detector that times out or raises is reported in `verdict.degraded` and
never takes the pipeline down.

## Policy (YAML or JSON) — `load_policy("policy.yaml")`

```yaml
shadow_mode: false              # true = record verdicts/actions, enforce nothing
upper_threshold: 0.70
per_kind:
  file: {upper_threshold: 0.60}
fail_closed_kinds: [file]       # if every detector fails for a file, block instead of allow
require_approval_for_disruptive: true
rules:
  - name: quarantine-malware
    match: {kinds: [file], decisions: [BLOCK]}
    then: [{action: quarantine_file, target_from: payload.path}]
```

Response safety rails: **dry-run by default**, shadow mode never executes, disruptive actions
(`kill_process`, `block_ip`, `isolate_host`) wait for `engine.response.approve(id)`.

## Audit store

`LocalEventStore` is SQLite (stdlib) with a hash chain: `verify_chain()` detects edited or deleted
rows. Give it `chain_key=` to use HMAC so the chain cannot be recomputed without the key. Truncating
the tail is only detectable if you export `head()` elsewhere. LLM prompt text is stored as a hash
unless `store_llm_content=True`.

## Backward compatibility rules

Frozen (contract-tested in `tests/test_contract_public_api.py`): `sentinel.wrap`, `SentinelClient`,
`build_agent_mesh()`, `BayesianConsensus`, the `Decision` values, existing model fields, and the
gateway routes. New fields must be optional; new features go behind extras.
`tests/golden/harness.py` replays fixed requests through the real gateway and compares with the
recorded baseline — after an *intentional* behaviour change run
`python tests/golden/harness.py record` and review the diff.

## Tests

    pip install pytest pytest-asyncio fastapi httpx pydantic-settings sqlalchemy aiosqlite greenlet \
                python-jose passlib python-multipart pyyaml
    pytest -q
