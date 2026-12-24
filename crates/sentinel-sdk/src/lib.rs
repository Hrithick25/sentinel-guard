//! Embedded agent inspection. One session per conversation, shared across its tools.
//!
//! ```
//! use sentinel_sdk::{Session, Preset, Decision};
//! use serde_json::json;
//! let mut session = Session::local("task-7", Preset::Developer);
//! let check = session.inspect("files", &json!({
//!     "type": "tool_call", "tool": "read_file", "arguments": {"path":"README.md"}
//! })).expect("valid call");
//! assert_eq!(check.verdict.decision, Decision::Allow);
//! ```

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use sentinel_engine::capability::{Capabilities, Capability};
pub use sentinel_engine::{Decision, Engine, MemoryStore, Policy, Preset, Store, Verdict};
use sentinel_proto::{
    normalize, Direction, JsonRpcMessage, NormalizeContext, ServerRef, SessionRef, Transport,
    DEFAULT_MAX_MESSAGE_BYTES,
};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Serialize)]
pub struct Inspection {
    #[serde(flatten)]
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<u64>,
    /// For host-side audit attribution. Kept out of the existing API response.
    #[serde(skip)]
    pub tool: Option<String>,
}

struct Call {
    server: String,
    tool: String,
    external_id: Option<String>,
}

pub struct Session<S: Store> {
    pub engine: Engine<S>,
    session: SessionRef,
    next_id: u64,
    calls: HashMap<u64, Call>,
    external: HashMap<(String, String), u64>,
}

impl Session<MemoryStore> {
    /// Pins, pending decisions and history live only as long as this session.
    pub fn local(id: &str, preset: Preset) -> Self {
        Self::new(
            id,
            "embedded",
            Engine::with_policy(MemoryStore::default(), Policy::preset(preset)),
        )
    }
}

impl<S: Store> Session<S> {
    pub fn new(id: &str, source: &str, engine: Engine<S>) -> Self {
        Self {
            engine,
            session: SessionRef {
                session_id: id.to_owned(),
                client: Some(source.to_owned()),
            },
            next_id: 1,
            calls: HashMap::new(),
            external: HashMap::new(),
        }
    }

    /// Accepts the event object from the Guard inspect API. Errors must stop execution.
    /// 'server' is a trusted host label, never a value selected by the model.
    pub fn inspect(&mut self, server: &str, event: &Value) -> Result<Inspection, String> {
        if server.is_empty() || server.chars().count() > 128 {
            return Err("server must be 1 to 128 characters".into());
        }
        let kind = event["type"].as_str().ok_or("missing event.type")?;
        let sequence = self.next_id;
        self.next_id += 1;
        let ext = event["external_id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256);
        let mut call_id = None;
        let mut tool = None;
        let mut resolved = None;
        // The SDK knows each response's method. Unknown or stale IDs still produce
        // an untrusted tool result, never an uninspected generic JSON-RPC response.
        let (message, method) = match kind {
            "tool_call" => {
                let name = event["tool"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("missing tool")?;
                let args = event.get("arguments").cloned().unwrap_or_else(|| json!({}));
                if !args.is_object() {
                    return Err("arguments must be an object".into());
                }
                tool = Some(name.to_owned());
                call_id = Some(sequence);
                (
                    json!({"jsonrpc":"2.0", "id":sequence, "method":"tools/call",
                    "params":{"name":name,"arguments":args}}),
                    None,
                )
            }
            "tools_list" => {
                let tools = event["tools"].as_array().ok_or("tools must be an array")?;
                if tools
                    .iter()
                    .any(|t| t["name"].as_str().is_none_or(str::is_empty))
                {
                    return Err("each tool needs a name".into());
                }
                (
                    json!({"jsonrpc":"2.0","id":sequence,"result":{"tools":tools}}),
                    Some("tools/list"),
                )
            }
            "text" | "tool_result" => {
                if kind == "tool_result" {
                    resolved = event["call_id"]
                        .as_u64()
                        .or_else(|| {
                            self.external
                                .get(&(server.to_owned(), ext?.to_owned()))
                                .copied()
                        })
                        .filter(|id| self.calls.get(id).is_some_and(|c| c.server == server));
                    tool = resolved.map(|id| self.calls[&id].tool.clone());
                } else {
                    tool = Some("external text".into());
                }
                let data = event
                    .get("content")
                    .or_else(|| event.get("text"))
                    .ok_or("missing content")?;
                let content = match data {
                    Value::String(s) => json!([{"type":"text","text":s}]),
                    Value::Array(a) if a.iter().all(|v| v["type"].is_string()) => data.clone(),
                    other => json!([{"type":"text","text":other.to_string()}]),
                };
                (
                    json!({"jsonrpc":"2.0","id":resolved.unwrap_or(sequence),
                    "result":{"content":content,"isError":event["is_error"].as_bool().unwrap_or(false)}}),
                    Some("tools/call"),
                )
            }
            other => return Err(format!("unknown event type {other}")),
        };
        let mut declared: HashMap<String, Vec<Capability>> = HashMap::new();
        if let Some(c) = event.get("capabilities").filter(|_| kind == "tools_list") {
            declared = serde_json::from_value(c.clone())
                .map_err(|e| format!("invalid capabilities: {e}"))?;
        }
        let raw = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
        let msg =
            JsonRpcMessage::parse(&raw, DEFAULT_MAX_MESSAGE_BYTES).map_err(|e| e.to_string())?;
        let ev = normalize(
            &msg,
            NormalizeContext {
                event_id: format!("{}-{sequence}", self.session.session_id),
                observed_at_ms: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
                session: self.session.clone(),
                server: ServerRef {
                    server_id: format!(
                        "sdk-{}",
                        &sentinel_engine::canonical::sha256_hex(server.as_bytes())[..16]
                    ),
                    name: server.to_owned(),
                    transport: Transport::Stdio,
                    launch: None,
                },
                direction: if method.is_some() {
                    Direction::ServerToClient
                } else {
                    Direction::ClientToServer
                },
                protocol_version: None,
                correlated_method: method,
                raw_len: raw.len(),
            },
        );
        for (name, caps) in &declared {
            self.engine.declare(
                &ev.server.server_id,
                name,
                Capabilities::from_declared(caps),
            );
        }
        let verdict = self.engine.inspect(&ev);
        if let Some(id) = resolved {
            if let Some(call) = self.calls.remove(&id) {
                if let Some(external_id) = call.external_id {
                    let key = (call.server, external_id);
                    if self.external.get(&key) == Some(&id) {
                        self.external.remove(&key);
                    }
                }
            }
        }
        if let (Some(id), Some(name)) = (call_id, &tool) {
            if verdict.decision < Decision::Hold {
                if self.calls.len() >= 1024 {
                    self.calls.clear();
                    self.external.clear();
                }
                if let Some(key) = ext {
                    self.external
                        .insert((server.to_owned(), key.to_owned()), id);
                }
                self.calls.insert(
                    id,
                    Call {
                        server: server.to_owned(),
                        tool: name.clone(),
                        external_id: ext.map(String::from),
                    },
                );
            }
        }
        Ok(Inspection {
            verdict,
            call_id,
            tool,
        })
    }
}
