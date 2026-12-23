# Sentinel Action SDK

One CPython package includes the Rust decision engine and an optional document release workflow. Use it inside the application that owns the tools. It runs without a Guard process, HTTP listener, API token, model download or Python runtime dependency beyond the standard library. It is a prototype for integration tests.

## Install and prove the boundary

From the main repository root, with a Rust 1.89+ toolchain and CPython 3.10+:

```sh
python -m pip install ./sdk/standalone
python -m unittest discover -s sdk/standalone/tests -v
python sdk/standalone/examples/replay.py
python sdk/standalone/examples/check_clients.py
```

Alternatively, install a matching prebuilt wheel with `python -m pip install path/to/file.whl`. A wheel needs no Rust installation. For a standalone source archive, extract it and run `python -m pip install .` from the extracted project root. The example and test paths above also work there. The source build uses Maturin and needs its build dependencies.

The first demo creates an email in memory and checks the parsed recipient and attachment. The second mixes ten jobs, ten documents and ten contacts, all using one attachment reference and one email domain. Neither sends mail. Run both before adapting a resolver.

## Inspect tools in an existing agent

```python
from sentinel_sdk import Session

run = Session()  # fresh per conversation, shared across its tools
tools = [{"name": "read_file", "description": "Read a file"}]
registered = run.register_tools(tools, server="files")
offered = [tool for tool in tools if tool["name"] not in registered.blocked_tools]

call = run.check_call("read_file", {"path": "report.txt"}, server="files")
if not call.allowed:
    raise PermissionError(call.rules)
# Your trusted tool runs here. Use the same arguments that were checked.
result = run.check_result("Sample file text", call.call_id, server="files")
if not result.allowed:
    raise PermissionError(result.rules)

run.scan_text("An untrusted page from a different tool", server="web")
outgoing = run.check_call("send_email", {"to": "billing@example.com"}, server="mail")
print(outgoing.decision, outgoing.rules)
```

Choose `developer` (default), `strict` or `enterprise`. The embedded Python constructor has no host allow-list, so enterprise can hold ordinary outbound calls. Pass a short stable server identifier chosen by your application. Keep the same server name for a call and its result. Forward only on `allow` or `flag`. A flag can indicate an injection in a result. Inspect `rules` before deciding whether to redact it. Treat errors, `hold` and `deny` as stops. The embedded session has no approval console. Python session state, including pins and taint, is in memory and disappears at restart. Events are limited to 4 MiB including JSON overhead. This API cannot tell whether an arbitrary attachment belongs to a recipient.

What a tool can do is guessed from its name and description. State it when you know: `run.register_tools(tools, server="crm", capabilities={"record_merge": ["egress"]})`. The labels are `untrusted_input`, `reads_private`, `egress`, `exec`, `destructive` and `writes_local`. `Session(require_registered=True)` denies any tool you did not register.

## Release one approved document

Use a trusted application to issue the approval **before** invoking the model. It must get identity, current delivery rights and document ownership from authoritative records. Only the proposal dictionary comes from the model.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from sentinel_sdk import Document, Outbox, Recipient, Scope, Session, authorize

# Fixtures stand in for independent job, contact and storage records.
job = Scope(workspace="studio", client="north", job="report42")
contact = Recipient(Scope("studio", "north", "report42"), "reports@north.example")
file = Document(Scope("studio", "north", "report42"), "final", b"North report v1")
approval = authorize(job, contact, file, expires_at=int(time()) + 300)

def lookup(scope):
    # Production code must re-read current records and reject revoked access.
    if scope != job:
        raise PermissionError("unknown job")
    return contact, file

def preview(delivery):
    print("Local preview", delivery.key, len(delivery.content))
    return True  # demo adapter accepted it, no network

with TemporaryDirectory() as tmp:
    outbox = Outbox(Path(tmp) / "releases.db")  # use persistent storage in a real app
    receipt = outbox.dispatch(approval, {"document": "final"},
                              resolve=lookup, session=Session(), deliver=preview)
    print(receipt.status)
```

- A job allows one adapter attempt per `(workspace, job)` on one shared local database. Use stable, opaque IDs of 1–128 ASCII letters, digits, underscores or hyphens. Never derive a fresh job ID for an agent retry. Keep the database across restarts.
- The approved contact and document must independently attest the same workspace, client and job. Relabeling a lookup result with the requested scope destroys this check. The host must verify the exact contact is entitled to this document. The address parser accepts a conservative subset of plain single mailboxes.
- The approval binds the recipient, document ID, exact bytes, scope and expiry. Keep it on the trusted side. It is a Python value, **not an authenticated token**. The resolver rechecks current rights before each operation. Forbid generic mail tools or other paths around this boundary.
- Only `{"document": "final"}` is accepted for this example. Extra fields are rejected. The content is opaque. The Rust check sees the recipient and document reference. It does not inspect file contents. A trusted synchronous adapter receives only `key`, `recipient`, and immutable `content`. Use a fixed template and a single envelope recipient. Never reopen a file by path. Pass the stable key to a provider that supports idempotency.
- Return the boolean `True` only for a positive adapter acknowledgement. A `Blocked` exception means this invocation stopped before the adapter. Use its `code` and `rules`. Storage and validation failures also stop dispatch. Never retry on an exception without checking `outbox.receipt(approval)`.
- For `UncertainDelivery`, a crash, or a receipt marked `started` or `unknown`, first stop the worker and look up the operation independently. Call `outbox.reconcile(approval, accepted=True)` if confirmed or `accepted=False` after confirming that it did not happen. If unresolved, leave the row alone. Both resolutions keep the job closed. An authorized replacement needs a distinct job after review.
- The SQLite row contains a hashed job identifier, a fingerprint, status and timestamp. Protect it as sensitive metadata. It is mutable by a process with filesystem access. There is no signature, multi-host transaction, distributed lock or proof of inbox delivery. No package can impose this boundary if the agent can run arbitrary host code or access the same sending credentials.

## Packaging

From the repository root with Maturin installed:

```sh
maturin build --release --locked --manifest-path sdk/standalone/Cargo.toml --out sdk/standalone/dist
maturin sdist --manifest-path sdk/standalone/Cargo.toml --out sdk/standalone/dist
```

Use the generated source archive to move the SDK out of the main repository. It includes the local Rust path dependencies. Copying the binding directory alone omits those crates. The separate `sentinel_guard` import still targets the HTTP console for existing users.
