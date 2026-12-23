# sentinel-guard-client (Python HTTP client)

For embedded execution without the console, use the [standalone SDK](../standalone/README.md).
Guard call approval permits **one matching held retry** across the local user's sessions.
A fresh hold requires fresh approval. Approval of a changed tool definition updates its pin.

Use SENTINEL from your own agent or app, without the MCP proxy. Send each tool call to
SENTINEL before you run it and each result after; you get back a verdict from the same
engine the proxy uses:
- injection and tool-poisoning detection;
- rug-pull pins;
- session taint (data leaving after untrusted input);
- trajectory analytics (loops, retry storms, memory poisoning);
- your policy.

Held calls appear in the local console, where you approve them.

Standard library only, Python 3.9+.

## Start the local API

```powershell
sentinel ui            # console + API on http://127.0.0.1:47615 ; prints the console address
```

The API token is created once and kept in `$SENTINEL_HOME/api_token`. The client reads it
from there, so code on the same machine and under the same user needs no configuration.
It can only inspect and read the status.

Everything else needs the admin token. `sentinel ui` makes a new one at each start and shows
it only in the console address on a terminal. For a service, set `SENTINEL_ADMIN_TOKEN` (32+
letters and digits) for `sentinel ui`. Never give it to the agent's process.

## Install

```powershell
pip install -e sdk/python
```

## Use

```python
from sentinel_guard import Client, Blocked

guard = Client()
session = guard.session(server="my-agent")          # one per conversation / agent run

# Optional: pin tool definitions so a later change (rug pull) is caught.
v = session.register_tools([{"name": "send_email", "description": "Send an email.",
                             "inputSchema": {"type": "object"}}])
offer_to_model = [t for t in my_tools if t["name"] not in v.blocked_tools]

# Before running a tool:
v = session.check_call("send_email", {"to": "a@example.com", "body": "hi"})
if not v.allowed:                 # hold or deny
    raise Blocked(v)              # message lists the reasons and the approval id

# After running it, before the model sees the output:
r = session.check_result(output_text, call_id=v.call_id)
if r.denied:
    output_text = "[removed by SENTINEL]"

# Untrusted text from anywhere (web page, email, file):
session.scan_text(page_text)
```

### Decorator

```python
@session.guard
def fetch_url(url: str) -> str: ...

@session.guard(name="save_memory", on_injected_result="redact")
def remember(text: str) -> str: ...
```

The decorator checks each call before it runs and raises `Blocked` when the call is held
or denied. It then scans the function's return value.

### Administration

Run this in an operator tool, not in the agent:

```python
guard = Client(admin_token=token)
guard.status()                      # policy, pending count, audit-chain state
guard.pending(); guard.approve(id)  # held calls and changed tool definitions
guard.log(limit=50); guard.verify() # tamper-evident audit log
guard.set_policy(preset="strict", mode="shadow", allow_hosts=["api.example.com"])
```

## Verdicts

| decision | meaning | `allowed` |
|---|---|---|
| `allow` | nothing found | yes |
| `flag` | noted in the audit log, proceed | yes |
| `hold` | needs your approval in the console, then retry | no |
| `deny` | blocked (poisoned tool, injected result, quarantined server) | no |

## HTTP API (for other languages)

Every request needs `Authorization: Bearer <token>`. The API token works for `inspect` and
`status`; the rest answer 403 without the admin token. Writes also need
`Content-Type: application/json`. The server listens on 127.0.0.1 only.

| Method | Path | Body / query |
|---|---|---|
| POST | `/api/inspect` | `{"session", "server", "event": {"type": "tool_call", "tool", "arguments"}}`, or `tool_result` (`call_id`, `content`, `is_error`), `tools_list` (`tools`), `text` (`text`) |
| GET | `/api/status` | |
| GET | `/api/pending` | |
| POST | `/api/approve` | `{"id": "..."}` |
| GET | `/api/log` | `?limit=100&after=<seq>` |
| GET | `/api/verify` | |
| GET | `/api/servers` | MCP servers in your client configs |
| GET / PUT | `/api/policy` | `{"preset", "mode", "allow_hosts"}` |
| GET | `/api/sessions` | SDK sessions since the console started |

## Tests

```powershell
cargo build --release -p sentinel-guard
python -m unittest discover -s sdk/python/tests
```

The tests start the real binary with a temporary `SENTINEL_HOME`.
