//! Per-session engines for callers that are not the stdio proxy: the SDK API
//! (`sentinel ui`) and the LLM API proxy (`sentinel llm-proxy`).
//!
//! Conversion and session-local state live in sentinel-sdk. This host owns
//! the session cache, persistence, runtime configuration and audit output.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;

use sentinel_engine::Engine;
use sentinel_ledger::{load_or_create_key, Ledger};
use sentinel_sdk::Session;
use serde_json::{json, Value};

use crate::paths;
use crate::state::FileStore;

const MAX_SESSIONS: usize = 64;
/// Dropped sessions that had seen untrusted or private data, remembered by name only.
const MAX_DROPPED: usize = 100_000;

struct SdkSession {
    inner: Session<FileStore>,
    last_used: Instant,
    events: u64,
    server: String,
}

pub struct Sessions {
    source: &'static str,
    sessions: Mutex<HashMap<String, SdkSession>>,
    dropped: Mutex<HashSet<String>>,
    ledger: Mutex<Option<Ledger>>,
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
            dropped: Mutex::new(HashSet::new()),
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
                    "untrusted_sources": s.inner.engine.taint.untrusted_sources,
                    "private_sources": s.inner.engine.taint.private_sources,
                    "injection_sources": s.inner.engine.taint.injection_sources,
                    "tools": s.inner.engine.trajectory.tool_counts().into_iter()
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
            .to_owned();
        let server_name = body
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or("sdk")
            .to_owned();
        if session_id.is_empty() || session_id.chars().count() > 128 {
            return Err("session must be 1 to 128 characters".into());
        }
        let event = body.get("event").ok_or("missing `event`")?;
        let kind = event
            .get("type")
            .and_then(Value::as_str)
            .ok_or("missing `event.type`")?;

        let mut sessions = self.sessions.lock().map_err(|_| "session lock poisoned")?;
        let mut dropped = self.dropped.lock().map_err(|_| "session lock poisoned")?;
        if !sessions.contains_key(&session_id) && sessions.len() >= MAX_SESSIONS {
            if let Some(oldest) = sessions
                .iter()
                .max_by_key(|(_, s)| s.last_used.elapsed())
                .map(|(k, _)| k.clone())
            {
                let t = &sessions[&oldest].inner.engine.taint;
                if t.has_injection() || t.is_untrusted() || !t.private_sources.is_empty() {
                    if dropped.len() >= MAX_DROPPED {
                        return Err("too many sessions; restart SENTINEL to start over".into());
                    }
                    dropped.insert(oldest.clone());
                }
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
            if dropped.remove(&session_id) {
                engine
                    .taint
                    .assume_injected("earlier history of this session that was dropped");
            }
            SdkSession {
                inner: Session::new(&session_id, self.source, engine),
                last_used: Instant::now(),
                events: 0,
                server: server_name.clone(),
            }
        });
        sess.last_used = Instant::now();
        sess.events += 1;
        let inspection = sess.inner.inspect(&server_name, event)?;
        drop(dropped);
        drop(sessions);

        let out = serde_json::to_value(&inspection).map_err(|e| e.to_string())?;
        let verdict = &inspection.verdict;
        self.audit(json!({
            "source": self.source, "session": session_id, "server": server_name, "event": kind,
            "tool": inspection.tool, "decision": verdict.decision, "approval_id": verdict.approval_id,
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
