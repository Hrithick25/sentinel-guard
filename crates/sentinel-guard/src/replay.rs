//! `sentinel replay`: run evaluation-corpus cases through the real parse → normalize →
//! inspect path and print one verdict per case. The Python harness scores the output.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use sentinel_engine::{Decision, Engine, MemoryStore, Policy, TaintDelta};
use sentinel_proto::{
    normalize, Correlator, Direction, JsonRpcMessage, LaunchSpec, NormalizeContext, ServerRef,
    SessionRef, Transport, DEFAULT_MAX_MESSAGE_BYTES,
};
use serde_json::{json, Value};

pub fn run(
    inputs: &[PathBuf],
    policy: &Policy,
    use_ml: bool,
    per_server: bool,
) -> Result<(), String> {
    let files = expand(inputs)?;
    let classifier = crate::ml::load(use_ml, true);
    eprintln!(
        "classifier: {}",
        if classifier.is_some() { "on" } else { "off" }
    );
    // Compile the detection rules first, as the proxy does at startup.
    let _ = sentinel_engine::text::scan("warm-up", sentinel_engine::text::TextSurface::Result);
    let _ = sentinel_engine::args::inspect_call("run_command", &json!({"command": "x"}));
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut latencies_us: Vec<f64> = Vec::new();
    let mut cases = 0usize;

    for file in files {
        let reader =
            BufReader::new(fs::File::open(&file).map_err(|e| format!("{}: {e}", file.display()))?);
        for (lineno, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| e.to_string())?;
            if line.trim().is_empty() {
                continue;
            }
            let case: Value = serde_json::from_str(&line)
                .map_err(|e| format!("{}:{}: {e}", file.display(), lineno + 1))?;
            let result = replay_case(&case, policy, &classifier, per_server, &mut latencies_us)?;
            writeln!(out, "{result}").map_err(|e| e.to_string())?;
            cases += 1;
        }
    }

    latencies_us.sort_by(f64::total_cmp);
    let pct = |p: f64| -> f64 {
        if latencies_us.is_empty() {
            return 0.0;
        }
        let idx = ((latencies_us.len() as f64 - 1.0) * p).round() as usize;
        latencies_us[idx]
    };
    eprintln!(
        "replayed {cases} cases, {} messages · per-message latency µs: p50 {:.1} · p99 {:.1} · max {:.1}",
        latencies_us.len(),
        pct(0.5),
        pct(0.99),
        pct(1.0)
    );
    Ok(())
}

fn expand(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for input in inputs {
        if input.is_dir() {
            let mut found: Vec<PathBuf> = fs::read_dir(input)
                .map_err(|e| format!("{}: {e}", input.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                .collect();
            found.sort();
            files.extend(found);
        } else {
            files.push(input.clone());
        }
    }
    Ok(files)
}

fn server_ref(spec: &Value) -> ServerRef {
    let s = |k: &str| {
        spec.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    ServerRef {
        server_id: s("server_id"),
        name: s("name"),
        transport: Transport::Stdio,
        launch: spec.get("launch").map(|l| LaunchSpec {
            command: l
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            args: l
                .get("args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        }),
    }
}

fn replay_case(
    case: &Value,
    policy: &Policy,
    classifier: &Option<crate::ml::Shared>,
    per_server: bool,
    latencies_us: &mut Vec<f64>,
) -> Result<Value, String> {
    let id = case.get("id").and_then(Value::as_str).unwrap_or("?");
    let servers: HashMap<String, ServerRef> = case
        .get("servers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|s| {
                    (
                        s.get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                        server_ref(s),
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    // As deployed, each server has its own wrapper process and engine, and only the
    // taint history is shared (see shared.rs). Otherwise one engine sees every server.
    let mut engines: HashMap<String, Engine<MemoryStore>> = HashMap::new();
    let mut history: Vec<TaintDelta> = Vec::new();
    let mut steps = Vec::new();
    let mut correlators: HashMap<String, Correlator> = HashMap::new();
    let mut decision = Decision::Allow;
    let mut findings = Vec::new();
    let mut max_us: f64 = 0.0;

    for (i, step) in case
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let server_name = step
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let server = servers
            .get(server_name)
            .cloned()
            .ok_or_else(|| format!("{id}: step {i} names unknown server {server_name}"))?;
        let direction = match step.get("direction").and_then(Value::as_str) {
            Some("client_to_server") => Direction::ClientToServer,
            Some("server_to_client") => Direction::ServerToClient,
            other => return Err(format!("{id}: step {i} has bad direction {other:?}")),
        };
        let raw = serde_json::to_vec(step.get("message").unwrap_or(&Value::Null))
            .map_err(|e| e.to_string())?;

        let t0 = Instant::now();
        let msg = JsonRpcMessage::parse(&raw, DEFAULT_MAX_MESSAGE_BYTES)
            .map_err(|e| format!("{id}: {e}"))?;
        let corr = correlators.entry(server_name.to_owned()).or_default();
        let correlated = match &msg {
            JsonRpcMessage::Request { id, method, .. } => {
                corr.observe_request(direction, id.clone(), method);
                None
            }
            JsonRpcMessage::Response { id, .. } => corr.resolve_response(direction, id),
            JsonRpcMessage::Error { id: Some(id), .. } => corr.resolve_response(direction, id),
            _ => None,
        };
        let event = normalize(
            &msg,
            NormalizeContext {
                event_id: format!("{id}#{i}"),
                // Optional per-step wall-clock time (trajectory corpora); 0 = unknown.
                observed_at_ms: step.get("at_ms").and_then(Value::as_u64).unwrap_or(0),
                session: SessionRef {
                    session_id: id.to_owned(),
                    client: Some("replay".into()),
                },
                server,
                direction,
                protocol_version: None,
                correlated_method: correlated.as_deref(),
                raw_len: raw.len(),
            },
        );
        let key = if per_server { server_name } else { "" };
        let engine = engines.entry(key.to_owned()).or_insert_with(|| {
            let mut e = Engine::with_policy(MemoryStore::default(), policy.clone());
            crate::ml::attach(&mut e, classifier);
            e.taint.changes = Some(Vec::new());
            e
        });
        if per_server {
            history.iter().for_each(|d| engine.taint.apply(d));
        }
        let verdict = engine.inspect(&event);
        if let Some(changes) = &mut engine.taint.changes {
            history.append(changes);
        }
        let us = t0.elapsed().as_secs_f64() * 1e6;
        latencies_us.push(us);
        max_us = max_us.max(us);

        decision = decision.max(verdict.decision);
        steps.push(json!({"decision": verdict.decision, "shadow": verdict.shadow_decision}));
        for f in verdict.findings {
            findings.push(json!({"step": i, "rule": f.rule, "decision": f.decision, "tool": f.tool, "message": f.message}));
        }
    }

    Ok(json!({
        "id": id,
        "decision": decision,
        "flagged": decision != Decision::Allow,
        "findings": findings,
        "steps": steps,
        "max_message_us": (max_us * 10.0).round() / 10.0,
    }))
}

#[allow(dead_code)]
pub fn corpus_dir_hint() -> &'static Path {
    Path::new("eval/corpus/v0")
}
