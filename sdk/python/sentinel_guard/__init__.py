"""Python client for the local SENTINEL Guard API (`sentinel ui`).

Your own agent or app sends each tool call to SENTINEL before running it, and each tool
result after; SENTINEL answers with a verdict using the same engine as the MCP proxy:
injection and poisoning detection, rug-pull pins, session taint (exfiltration after
untrusted input), trajectory analytics and your policy. Held calls show up in the console
for approval.

    from sentinel_guard import Client, Blocked

    guard = Client()                      # finds the local API and its token
    session = guard.session("support-bot")
    v = session.check_call("send_email", {"to": "x@example.com", "body": "..."})
    if not v.allowed:
        raise Blocked(v)

Standard library only. The API listens on 127.0.0.1; the token is read from
`$SENTINEL_HOME/api_token` (or passed in). That token can only inspect. Approving calls,
reading the log and changing policy need `admin_token`; never give it to an agent process.
"""
from __future__ import annotations

import functools
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, TypeVar

__all__ = ["Client", "Session", "Verdict", "Finding", "Blocked", "SentinelError", "data_dir"]
__version__ = "0.3.0"

DEFAULT_PORT = 47615
F = TypeVar("F", bound=Callable[..., Any])


class SentinelError(RuntimeError):
    """The API could not be reached or refused the request."""


def data_dir() -> Path:
    """Where SENTINEL keeps its state; the same rules as the Rust binary."""
    home = os.environ.get("SENTINEL_HOME")
    if home:
        return Path(home)
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "Sentinel"
    user = Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or ".")
    if sys.platform == "darwin":
        return user / "Library" / "Application Support" / "Sentinel"
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else user / ".local" / "share") / "sentinel"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    decision: str
    surface: str
    message: str
    tool: Optional[str] = None
    score: Optional[float] = None

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "Finding":
        return cls(rule=d.get("rule", ""), severity=d.get("severity", ""), decision=d.get("decision", ""),
                   surface=d.get("surface", ""), message=d.get("message", ""), tool=d.get("tool"),
                   score=d.get("score"))


@dataclass(frozen=True)
class Verdict:
    decision: str
    findings: List[Finding] = field(default_factory=list)
    approval_id: Optional[str] = None
    shadow_decision: Optional[str] = None
    blocked_tools: List[str] = field(default_factory=list)
    call_id: Optional[int] = None

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "Verdict":
        if not isinstance(d, dict) or d.get("decision") not in ("allow", "flag", "hold", "deny"):
            raise SentinelError("missing or invalid inspection decision")
        return cls(decision=d["decision"],
                   findings=[Finding.from_json(f) for f in d.get("findings", [])],
                   approval_id=d.get("approval_id"), shadow_decision=d.get("shadow_decision"),
                   blocked_tools=list(d.get("blocked_tools", [])), call_id=d.get("call_id"))

    @property
    def allowed(self) -> bool:
        """True for allow and flag (flag means: proceed, but it was noted)."""
        return self.decision in ("allow", "flag")

    @property
    def held(self) -> bool:
        return self.decision == "hold"

    @property
    def denied(self) -> bool:
        return self.decision == "deny"

    def reasons(self) -> List[str]:
        return [f"{f.rule}: {f.message}" for f in self.findings]


class Blocked(Exception):
    """A tool call SENTINEL held or denied."""

    def __init__(self, verdict: Verdict, tool: str = "") -> None:
        self.verdict = verdict
        hint = f" Approve it in the console (id {verdict.approval_id}) and retry." if verdict.held and verdict.approval_id else ""
        super().__init__(f"SENTINEL {verdict.decision} {tool}: " + "; ".join(verdict.reasons()) + hint)


class Client:
    """Talks to `sentinel ui` on 127.0.0.1."""

    def __init__(self, base_url: Optional[str] = None, token: Optional[str] = None, timeout: float = 5.0,
                 home: Optional[Path] = None, admin_token: Optional[str] = None) -> None:
        home = Path(home) if home else data_dir()
        if base_url is None:
            port = DEFAULT_PORT
            try:
                port = int(json.loads((home / "api.json").read_text(encoding="utf-8"))["port"])
            except (OSError, ValueError, KeyError):
                pass
            base_url = f"http://127.0.0.1:{port}"
        if token is None:
            try:
                token = (home / "api_token").read_text(encoding="utf-8").strip()
            except OSError as e:
                raise SentinelError(f"no API token at {home / 'api_token'}: start `sentinel ui` first") from e
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._admin_token = admin_token
        self.timeout = timeout

    # ── transport ──────────────────────────────────────────────────────────
    def _request(self, method: str, path: str, body: Any = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base_url + "/api/" + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + (self._admin_token or self._token))
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (local API)
                return json.loads(resp.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read().decode("utf-8")).get("error", str(e))
            except ValueError:
                msg = str(e)
            raise SentinelError(f"{e.code}: {msg}") from None
        except urllib.error.URLError as e:
            raise SentinelError(f"cannot reach SENTINEL at {self.base_url} ({e.reason}); is `sentinel ui` running?") from None

    # ── inspection ─────────────────────────────────────────────────────────
    def session(self, server: str = "sdk", session_id: Optional[str] = None) -> "Session":
        """A conversation or agent run. Taint and trajectory are tracked per session."""
        return Session(self, server, session_id or uuid.uuid4().hex)

    def inspect(self, session_id: str, server: str, event: Dict[str, Any]) -> Verdict:
        return Verdict.from_json(self._request("POST", "inspect", {"session": session_id, "server": server, "event": event}))

    # ── administration ─────────────────────────────────────────────────────
    def status(self) -> Dict[str, Any]:
        return self._request("GET", "status")

    def pending(self) -> Dict[str, Any]:
        return self._request("GET", "pending")

    def approve(self, approval_id: str) -> Dict[str, Any]:
        return self._request("POST", "approve", {"id": approval_id})

    def log(self, limit: int = 100, after: Optional[int] = None) -> List[Dict[str, Any]]:
        q = f"log?limit={int(limit)}" + (f"&after={int(after)}" if after is not None else "")
        return self._request("GET", q)

    def verify(self) -> Dict[str, Any]:
        return self._request("GET", "verify")

    def servers(self) -> Dict[str, Any]:
        return self._request("GET", "servers")

    def quarantine(self, server: str, reason: str = "quarantined via SDK") -> Dict[str, Any]:
        """Kill a server's running sessions and block it from starting again."""
        return self._request("POST", "quarantine", {"name": server, "quarantined": True, "reason": reason})

    def release(self, server: str) -> Dict[str, Any]:
        return self._request("POST", "quarantine", {"name": server, "quarantined": False})

    def policy(self) -> Dict[str, Any]:
        return self._request("GET", "policy")

    def set_policy(self, preset: Optional[str] = None, mode: Optional[str] = None,
                   allow_hosts: Optional[Iterable[str]] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {}
        if preset is not None:
            body["preset"] = preset
        if mode is not None:
            body["mode"] = mode
        if allow_hosts is not None:
            body["allow_hosts"] = list(allow_hosts)
        return self._request("PUT", "policy", body)


class Session:
    """One agent session. Send calls before running them and results after."""

    def __init__(self, client: Client, server: str, session_id: str) -> None:
        self.client, self.server, self.id = client, server, session_id

    def register_tools(self, tools: List[Dict[str, Any]]) -> Verdict:
        """Pin tool definitions (`name`, `description`, `inputSchema`); changes are caught later.
        `verdict.blocked_tools` lists tools that should not be offered to the model."""
        return self.client.inspect(self.id, self.server, {"type": "tools_list", "tools": tools})

    def check_call(self, tool: str, arguments: Optional[Dict[str, Any]] = None) -> Verdict:
        return self.client.inspect(self.id, self.server, {"type": "tool_call", "tool": tool, "arguments": arguments or {}})

    def check_result(self, content: Any, call_id: Optional[int] = None, is_error: bool = False) -> Verdict:
        """Scan what a tool returned before the model sees it. Pass the `call_id` from
        `check_call` so taint knows which tool it came from."""
        event: Dict[str, Any] = {"type": "tool_result", "content": content, "is_error": is_error}
        if call_id is not None:
            event["call_id"] = call_id
        return self.client.inspect(self.id, self.server, event)

    def scan_text(self, text: str) -> Verdict:
        """Scan untrusted text from anywhere (a web page, a file, an email)."""
        return self.client.inspect(self.id, self.server, {"type": "text", "text": text})

    def guard(self, fn: Optional[F] = None, *, name: Optional[str] = None, on_injected_result: str = "raise") -> Any:
        """Decorator: check each call before running the function and scan its result.

        `on_injected_result`: "raise" (default) raises Blocked when the result is denied;
        "redact" returns a notice string instead of the result.
        """
        def wrap(f: F) -> F:
            tool = name or f.__name__

            @functools.wraps(f)
            def inner(*args: Any, **kwargs: Any) -> Any:
                arguments = dict(kwargs)
                if args:
                    arguments["_args"] = list(args)
                v = self.check_call(tool, arguments)
                if not v.allowed:
                    raise Blocked(v, tool)
                try:
                    result = f(*args, **kwargs)
                except Exception:
                    self.check_result("error", v.call_id, is_error=True)
                    raise
                text = result if isinstance(result, str) else json.dumps(result, default=str)
                rv = self.check_result(text, v.call_id)
                if rv.denied:
                    if on_injected_result == "redact":
                        return f"[SENTINEL removed this {tool} result: " + "; ".join(rv.reasons()) + "]"
                    raise Blocked(rv, tool)
                return result
            return inner  # type: ignore[return-value]
        return wrap(fn) if fn is not None else wrap
