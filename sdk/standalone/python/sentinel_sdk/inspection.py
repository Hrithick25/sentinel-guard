"""One in-process Rust session per agent run. No token, network or global policy."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ._native import Inspector


@dataclass(frozen=True)
class Verdict:
    decision: str
    rules: tuple[str, ...]
    blocked_tools: tuple[str, ...]
    call_id: int | None
    #: The rules that caused a hold or deny, without those that only flagged.
    blocking_rules: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.decision in ("allow", "flag")


class Session:
    def __init__(self, preset: str = "developer", *, require_registered: bool = False,
                 allow_hosts: list[str] | tuple[str, ...] = ()) -> None:
        """require_registered denies calls to tools not passed to register_tools.
        allow_hosts lists where the enterprise preset may send: "example.com" or
        "*.example.com". It never comes from a model.
        """
        if isinstance(allow_hosts, str):
            raise ValueError("allow_hosts must be a list of host names")
        self._engine = Inspector(preset, require_registered, list(allow_hosts))

    def _inspect(self, server: str, **event: Any) -> Verdict:
        data = json.dumps(event, allow_nan=False, ensure_ascii=False)
        result = json.loads(self._engine.inspect(server, data))
        return Verdict(
            result["decision"], tuple(f["rule"] for f in result["findings"]),
            tuple(result.get("blocked_tools", ())), result.get("call_id"),
            tuple(f["rule"] for f in result["findings"] if f["decision"] in ("hold", "deny")),
        )

    def register_tools(self, tools: list[dict], *, server: str = "app",
                       capabilities: dict[str, list[str]] | None = None) -> Verdict:
        """Capabilities replace the guess made from a tool's name: untrusted_input,
        reads_private, egress, exec, destructive, writes_local. Host code states them.
        Never copy them from an MCP server or a model.
        """
        return self._inspect(server, type="tools_list", tools=tools,
                             capabilities=capabilities or {})

    def check_call(self, tool: str, arguments: dict, *, server: str = "app") -> Verdict:
        return self._inspect(server, type="tool_call", tool=tool, arguments=arguments)

    def check_result(self, content: Any, call_id: int, *, server: str = "app",
                     is_error: bool = False) -> Verdict:
        # Application data can contain arbitrary arrays, including objects with a
        # "type" key. Render as JSON text rather than guessing MCP content blocks.
        text = content if isinstance(content, str) else json.dumps(content, allow_nan=False)
        return self._inspect(server, type="tool_result", content=text, call_id=call_id,
                             is_error=is_error)

    def scan_text(self, text: str, *, server: str = "app") -> Verdict:
        return self._inspect(server, type="text", text=text)
