//! Per-session engines for callers that are not the stdio proxy: the SDK API
//! (`sentinel ui`) and the LLM API proxy (`sentinel llm-proxy`).
//!
//! Each session keeps its own engine (taint, trajectory, in-flight calls). Events arrive
//! as small JSON objects and are turned into the same JSON-RPC messages the proxy sees,
//! so every detector applies unchanged.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sentinel_engine::Engine;
use sentinel_ledger::{load_or_create_key, Ledger};
use sentinel_proto::{
    normalize, Correlator, Direction, JsonRpcMessage, NormalizeContext, ServerRef, SessionRef,
    Transport, DEFAULT_MAX_MESSAGE_BYTES,
};
use serde_json::{json, Value};

use crate::paths;
use crate::state::FileStore;

const MAX_SESSIONS: usize = 64;

struct SdkSession {
    /// Caller ids (e.g. an LLM's tool_use id) → our call id.
    external_ids: HashMap<String, u64>,
    engine: Engine<FileStore>,
    correlator: Correlator,
    next_id: u64,
    last_used: Instant,
    events: u64,
    server: String,
    /// call_id → tool, so results can be labelled in the audit log (bounded).
    call_tools: HashMap<u64, String>,
}

pub struct Sessions {
    source: &'static str,
    sessions: Mutex<HashMap<String, SdkSession>>,
    ledger: Mutex<Option<Ledger>>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn open_ledger() -> Option<Ledger> {
    let key = load_or_create_key(&paths::key_file()).ok()?;
    Ledger::open(paths::ledger_file(), key).ok()
}

impl Sessions {
    pub fn new(source: &'static str) -> Self {
        Self {
            source,
            sessions: Mutex::new(HashMap::new()),
            ledger: Mutex::new(None),
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    pub fn summary(&self) -> Value {
        let Ok(sessions) = self.sessions.lock() else {
            return json!([]);
        };
        let mut out: Vec<Value> = sessions
            .iter()
            .map(|(id, s)| {
                json!({
                    "session": id,
                    "server": s.server,
                    "events": s.events,
                    "idle_s": s.last_used.elapsed().as_secs(),
                    "untrusted_sources": s.engine.taint.untrusted_sources,
                    "private_sources": s.engine.taint.private_sources,
                    "injection_sources": s.engine.taint.injection_sources,
                    "tools": s.engine.trajectory.tool_counts().into_iter()
                        .map(|(t, n)| json!({"tool": t, "calls": n})).collect::<Vec<_>>(),
                })
            })
            .collect();
        out.sort_by_key(|v| v["idle_s"].as_u64().unwrap_or(0));
        Value::Array(out)
    }

    /// The SDK entry point. Body:
    /// `{"session": "...", "server": "name", "event": {"type": "tool_call", "tool": "...",
    /// "arguments": {...}}}` (also `tool_result` with `call_id`, `content`, `is_error`;
    /// `tools_list` with `tools`; `text` with `text`).
    pub fn inspect(&self, body: &Value) -> Result<Value, String> {
        let session_id = body
            .get("session")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .chars()
            .take(128)
            .collect::<String>();
        let server_name = body
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or("sdk")
            .chars()
            .take(128)
            .collect::<String>();
        let event = body.get("event").ok_or("missing `event`")?;
        let kind = event
            .get("type")
            .and_then(Value::as_str)
            .ok_or("missing `event.type`")?;

        let mut sessions = self.sessions.lock().map_err(|_| "session lock poisoned")?;
        if !sessions.contains_key(&session_id) && sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = sessions
                .iter()
                .max_by_key(|(_, s)| s.last_used.elapsed())
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest);
            }
        }
        let sess = sessions.entry(session_id.clone()).or_insert_with(|| {
            let mut engine = Engine::with_policy(
                FileStore::new(paths::state_file()),
                crate::policy_file::load(),
            );
            let ml_on = std::env::var("SENTINEL_ML").is_ok_and(|v| v == "1");
            crate::ml::attach(&mut engine, &crate::ml::load(ml_on, true));
            SdkSession {
                engine,
                correlator: Correlator::default(),
                next_id: 1,
                last_used: Instant::now(),
                events: 0,
                server: server_name.clone(),
                call_tools: HashMap::new(),
                external_ids: HashMap::new(),
            }
        });
        sess.last_used = Instant::now();
        sess.events += 1;
        let server = ServerRef {
            server_id: format!(
                "sdk-{}",
                &sentinel_engine::canonical::sha256_hex(server_name.as_bytes())[..16]
            ),
            name: server_name.clone(),
            transport: Transport::Stdio,
            launch: None,
        };

        let mut result_tool: Option<String> = None;
        let (messages, call_id): (Vec<(Direction, Value)>, Option<u64>) = match kind {
            "tool_call" => {
                let tool = event
                    .get("tool")
                    .and_then(Value::as_str)
                    .ok_or("missing `tool`")?;
                let id = sess.next_id;
                sess.next_id += 1;
                if sess.call_tools.len() >= 1024 {
                    sess.call_tools.clear();
                }
                sess.call_tools.insert(id, tool.to_owned());
                if let Some(ext) = event.get("external_id").and_then(Value::as_str) {
                    if sess.external_ids.len() >= 1024 {
                        sess.external_ids.clear();
                    }
                    sess.external_ids
                        .insert(ext.chars().take(256).collect(), id);
                }
                let args = event.get("arguments").cloned().unwrap_or_else(|| json!({}));
                (
                    vec![(
                        Direction::ClientToServer,
                        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}}),
                    )],
                    Some(id),
                )
            }
            "tool_result" | "text" => {
                let known = event.get("call_id").and_then(Value::as_u64).or_else(|| {
                    event
                        .get("external_id")
                        .and_then(Value::as_str)
                        .and_then(|e| sess.external_ids.remove(e))
                });
                let id = match known {
                    Some(id) => id,
                    None => {
                        let id = sess.next_id;
                        sess.next_id += 1;
                        id
                    }
                };
                let content = match event.get("content").or_else(|| event.get("text")) {
                    Some(Value::String(s)) => json!([{"type": "text", "text": s}]),
                    Some(Value::Array(a)) => Value::Array(a.clone()),
                    Some(other) => json!([{"type": "text", "text": other.to_string()}]),
                    None => return Err("missing `content`".into()),
                };
                let is_error = event
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                result_tool = known
                    .and_then(|id| sess.call_tools.remove(&id))
                    .or_else(|| (kind == "text").then(|| "external text".to_owned()));
                let mut msgs = Vec::new();
                if kind == "text" || known.is_none() {
                    // Unknown origin: register a pseudo call so the result is correlated.
                    msgs.push((Direction::ClientToServer, json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "external_content", "arguments": {}}})));
                }
                msgs.push((Direction::ServerToClient, json!({"jsonrpc": "2.0", "id": id, "result": {"content": content, "isError": is_error}})));
                (msgs, None)
            }
            "tools_list" => {
                let tools = event.get("tools").cloned().ok_or("missing `tools`")?;
                let id = sess.next_id;
                sess.next_id += 1;
                (
                    vec![
                        (
                            Direction::ClientToServer,
                            json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"}),
                        ),
                        (
                            Direction::ServerToClient,
                            json!({"jsonrpc": "2.0", "id": id, "result": {"tools": tools}}),
                        ),
                    ],
                    None,
                )
            }
            other => return Err(format!("unknown event type `{other}`")),
        };

        let mut verdict = sentinel_engine::Verdict::allow();
        let last = messages.len() - 1;
        for (i, (direction, message)) in messages.into_iter().enumerate() {
            let raw = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
            let msg = JsonRpcMessage::parse(&raw, DEFAULT_MAX_MESSAGE_BYTES)
                .map_err(|e| e.to_string())?;
            let correlated = match &msg {
                JsonRpcMessage::Request { id, method, .. } => {
                    sess.correlator
                        .observe_request(direction, id.clone(), method);
                    None
                }
                JsonRpcMessage::Response { id, .. } => {
                    sess.correlator.resolve_response(direction, id)
                }
                _ => None,
            };
            let ev = normalize(
                &msg,
                NormalizeContext {
                    event_id: format!("{}-{session_id}-{}", self.source, now_ms()),
                    observed_at_ms: now_ms(),
                    session: SessionRef {
                        session_id: session_id.clone(),
                        client: Some(self.source.into()),
                    },
                    server: server.clone(),
                    direction,
                    protocol_version: None,
                    correlated_method: correlated.as_deref(),
                    raw_len: raw.len(),
                },
            );
            let v = sess.engine.inspect(&ev);
            if i == last {
                verdict = v;
            }
        }
        drop(sessions);

        let mut out = serde_json::to_value(&verdict).map_err(|e| e.to_string())?;
        if let (Some(obj), Some(id)) = (out.as_object_mut(), call_id) {
            obj.insert("call_id".into(), json!(id));
        }
        self.audit(json!({
            "source": self.source, "session": session_id, "server": server_name, "event": kind,
            "tool": event.get("tool").cloned().or(result_tool.map(Value::String)), "decision": verdict.decision, "approval_id": verdict.approval_id,
            "shadow_decision": verdict.shadow_decision,
            "findings": verdict.findings.iter().map(|f| json!({"rule": f.rule, "decision": f.decision, "message": f.message, "tool": f.tool})).collect::<Vec<_>>(),
        }));
        Ok(out)
    }

    pub fn audit(&self, body: Value) {
        if let Ok(mut l) = self.ledger.lock() {
            if l.is_none() {
                *l = open_ledger();
            }
            if let Some(ledger) = l.as_ref() {
                if let Err(e) = ledger.append(body) {
                    eprintln!("[sentinel ui] audit write failed: {e}");
                }
            }
        }
    }
}
