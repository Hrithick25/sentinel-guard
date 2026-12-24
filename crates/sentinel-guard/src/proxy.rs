//! `sentinel run -- <server command>`: a line-delimited stdio MCP proxy.
//!
//! ```text
//! MCP client ──stdin──▶ [client pump] ──▶ server stdin
//! MCP client ◀─stdout── [server pump] ◀── server stdout
//!                    (server stderr is passed straight through)
//! ```
//!
//! Every message is parsed, normalised and inspected before it is forwarded. Forwarded
//! messages are the *original bytes* (TM-T4), except a `tools/list` result with blocked
//! tools, which is re-serialised without them. Held or denied `tools/call` requests are
//! answered by the proxy with a JSON-RPC error and never reach the server.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sentinel_engine::{Decision, Engine, Verdict};
use sentinel_ledger::{load_or_create_key, Ledger};
use sentinel_proto::{
    normalize, AgentEvent, Correlator, Direction, JsonRpcMessage, LaunchSpec, NormalizeContext,
    Operation, RequestId, ServerRef, SessionRef, Transport, DEFAULT_MAX_MESSAGE_BYTES,
};
use serde_json::{json, Value};

use crate::paths;
use crate::shared::SharedHistory;
use crate::state::{pin_id, FileStore};

/// JSON-RPC error codes the proxy uses (implementation-defined server error range).
pub const CODE_DENIED: i64 = -32001;
pub const CODE_HELD: i64 = -32002;

pub struct RunOptions {
    pub name: String,
    pub client: Option<String>,
    pub command: Vec<String>,
    /// Run the server in a sandbox with these limits.
    pub sandbox: Option<crate::sandbox::Spec>,
}

struct Shared {
    engine: Engine<FileStore>,
    /// What the client's other servers have seen. `None`: could not be joined.
    history: Option<SharedHistory>,
    correlator: Correlator,
}

impl Shared {
    /// Inspect with the history of every server of this client. When that history cannot
    /// be read or written, sends are held rather than judged on part of the picture.
    fn inspect(&mut self, event: &AgentEvent) -> Verdict {
        let pulled = match &mut self.history {
            Some(h) if matches!(event.operation, Operation::CallTool { .. }) => h.pull(),
            _ => Ok(Vec::new()),
        };
        match pulled {
            Ok(deltas) => deltas.iter().for_each(|d| self.engine.taint.apply(d)),
            Err(e) => self.lost_history(&e),
        }
        let verdict = self.engine.inspect(event);
        let changes = self
            .engine
            .taint
            .changes
            .replace(Vec::new())
            .unwrap_or_default();
        if !changes.is_empty() {
            if let Some(Err(e)) = self.history.as_ref().map(|h| h.push(&changes)) {
                self.lost_history(&e);
            }
        }
        verdict
    }

    fn lost_history(&mut self, e: &io::Error) {
        eprintln!("[sentinel] shared session history unavailable: {e}; holding sends");
        self.engine
            .taint
            .assume_injected("shared session history that could not be read");
    }
}

struct Proxy {
    server: ServerRef,
    session: SessionRef,
    shared: Mutex<Shared>,
    client_out: Mutex<io::Stdout>,
    ledger: Option<Ledger>,
    store: FileStore,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Stable id for a configured server: same name and launch command → same pins.
pub fn server_id(name: &str, command: &[String]) -> String {
    let material = format!("{name}\u{0}{}", command.join("\u{0}"));
    format!(
        "srv-{}",
        &sentinel_engine::canonical::sha256_hex(material.as_bytes())[..16]
    )
}

pub fn run(opts: RunOptions) -> Result<ExitCode, String> {
    let (program, args) = opts
        .command
        .split_first()
        .ok_or("no server command given after `--`")?;
    let resolved = crate::sandbox::resolve_program(program);

    // Compile every detection regex now, not on the client's first message (~30-70 ms).
    let _ = sentinel_engine::text::scan("warm-up", sentinel_engine::text::TextSurface::Result);
    let _ = sentinel_engine::args::inspect_call(
        "run_command",
        &json!({"command": "x", "url": "http://x"}),
    );

    let mut session_bytes = [0u8; 8];
    getrandom::getrandom(&mut session_bytes).map_err(|e| e.to_string())?;
    let session_id: String = session_bytes.iter().map(|b| format!("{b:02x}")).collect();

    let ledger = load_or_create_key(&paths::key_file())
        .and_then(|key| Ledger::open(paths::ledger_file(), key))
        .map_err(|e| eprintln!("[sentinel] audit ledger unavailable: {e}"))
        .ok();

    let proxy = Arc::new(Proxy {
        server: ServerRef {
            server_id: server_id(&opts.name, &opts.command),
            name: opts.name.clone(),
            transport: Transport::Stdio,
            launch: Some(LaunchSpec {
                command: program.clone(),
                args: args.to_vec(),
            }),
        },
        session: SessionRef {
            session_id,
            client: opts.client.clone(),
        },
        shared: Mutex::new({
            let mut engine = {
                let mut engine = Engine::with_policy(
                    FileStore::new(paths::state_file()),
                    crate::policy_file::load(),
                );
                let ml_on = std::env::var("SENTINEL_ML").is_ok_and(|v| v == "1");
                crate::ml::attach(&mut engine, &crate::ml::load(ml_on, false));
                engine
            };
            engine.taint.changes = Some(Vec::new());
            let history = SharedHistory::join(opts.client.as_deref());
            let mut shared = Shared {
                engine,
                history: None,
                correlator: Correlator::default(),
            };
            match history {
                Ok(h) => shared.history = Some(h),
                Err(e) => shared.lost_history(&e),
            }
            shared
        }),
        client_out: Mutex::new(io::stdout()),
        ledger,
        store: FileStore::new(paths::state_file()),
    });

    if let Some(reason) = quarantined(&proxy.store, &opts.name) {
        eprintln!(
            "[sentinel] {} is quarantined ({reason}); not starting it. `sentinel release {}` lifts this.",
            opts.name, opts.name
        );
        proxy.audit(json!({"kind": "quarantine_refused_start", "reason": reason}));
        return Ok(ExitCode::FAILURE);
    }

    let mut child = crate::sandbox::spawn(
        &resolved,
        args,
        opts.sandbox.as_ref(),
        &proxy.server.server_id,
    )?;
    let child_in = child.take_stdin().ok_or("server stdin unavailable")?;
    let child_out = child.take_stdout().ok_or("server stdout unavailable")?;

    proxy.audit(json!({"kind": "session_start", "command": opts.command,
        "sandbox": opts.sandbox.as_ref().map(|s| json!({"allow_read": s.allow_read, "allow_write": s.allow_write, "allow_net": s.allow_net, "allow_lan": s.allow_lan}))}));

    let p = Arc::clone(&proxy);
    // The client pump blocks on our stdin; it is left running when the server exits.
    thread::spawn(move || p.client_pump(io::stdin().lock(), child_in));
    let p = Arc::clone(&proxy);
    let server_pump = thread::spawn(move || p.server_pump(child_out));

    // Wait for the server, checking every couple of seconds whether it was quarantined.
    let mut last_check = Instant::now();
    let code = loop {
        if let Some(code) = child.try_wait().map_err(|e| e.to_string())? {
            break code;
        }
        if last_check.elapsed() >= Duration::from_secs(2) {
            last_check = Instant::now();
            if let Some(reason) = quarantined(&proxy.store, &opts.name) {
                proxy.notice(&format!(
                    "{} was quarantined ({reason}): stopping it",
                    opts.name
                ));
                proxy.audit(json!({"kind": "quarantine_kill", "reason": reason}));
                child.kill();
            }
        }
        thread::sleep(Duration::from_millis(100));
    };
    // Whatever the server left running would keep its stdout open and the pump waiting.
    child.kill();
    let _ = server_pump.join();
    proxy.audit(json!({"kind": "session_end", "exit_code": code}));
    Ok(match code {
        Some(0) => ExitCode::SUCCESS,
        Some(c) => ExitCode::from(u8::try_from(c & 0xff).unwrap_or(1)),
        None => ExitCode::FAILURE,
    })
}

fn quarantined(store: &FileStore, name: &str) -> Option<String> {
    store.load().ok()?.quarantined.get(name).cloned()
}

/// Outcome of reading one line with a size cap.
enum Line {
    Data(Vec<u8>),
    TooLong(usize),
}

/// Read one `\n`-terminated line without buffering more than `max` bytes (TM-D1).
fn read_line_bounded(reader: &mut impl BufRead, max: usize) -> io::Result<Option<Line>> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(match (total, buf.is_empty()) {
                (0, _) => None,
                (_, true) => Some(Line::TooLong(total)),
                _ => Some(Line::Data(buf)),
            });
        }
        let (chunk, done) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (&available[..=i], true),
            None => (available, false),
        };
        let n = chunk.len();
        total += n;
        if total <= max {
            buf.extend_from_slice(chunk);
        } else {
            buf.clear();
        }
        reader.consume(n);
        if done {
            return Ok(Some(if total <= max {
                Line::Data(buf)
            } else {
                Line::TooLong(total)
            }));
        }
    }
}

fn trim_line(buf: &[u8]) -> &[u8] {
    let mut end = buf.len();
    while end > 0 && matches!(buf[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &buf[..end]
}

impl Proxy {
    fn client_pump(&self, stdin: impl Read, mut server_in: Box<dyn Write + Send>) {
        let mut reader = BufReader::new(stdin);
        loop {
            let line = match read_line_bounded(&mut reader, DEFAULT_MAX_MESSAGE_BYTES) {
                Ok(Some(Line::Data(buf))) => buf,
                Ok(Some(Line::TooLong(n))) => {
                    self.notice(&format!(
                        "dropped a {n}-byte message from the client (limit exceeded)"
                    ));
                    continue;
                }
                Ok(None) | Err(_) => break,
            };
            let raw = trim_line(&line);
            if raw.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match self.inspect(raw, Direction::ClientToServer) {
                Inspected::Forward => {
                    if server_in
                        .write_all(raw)
                        .and_then(|()| server_in.write_all(b"\n"))
                        .and_then(|()| server_in.flush())
                        .is_err()
                    {
                        break;
                    }
                }
                Inspected::Reply(reply) => self.send_to_client(reply.as_bytes()),
                Inspected::Replace(_) | Inspected::Drop => {}
            }
        }
        // Closing the server's stdin tells it the client has gone.
        drop(server_in);
    }

    fn server_pump(&self, stdout: impl Read) {
        let mut reader = BufReader::new(stdout);
        loop {
            let line = match read_line_bounded(&mut reader, DEFAULT_MAX_MESSAGE_BYTES) {
                Ok(Some(Line::Data(buf))) => buf,
                Ok(Some(Line::TooLong(n))) => {
                    self.notice(&format!(
                        "dropped a {n}-byte message from the server (limit exceeded)"
                    ));
                    continue;
                }
                Ok(None) | Err(_) => break,
            };
            let raw = trim_line(&line);
            if raw.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match self.inspect(raw, Direction::ServerToClient) {
                Inspected::Forward => self.send_to_client(raw),
                Inspected::Replace(bytes) => self.send_to_client(&bytes),
                Inspected::Reply(_) | Inspected::Drop => {}
            }
        }
    }

    fn send_to_client(&self, bytes: &[u8]) {
        let mut out = lock(&self.client_out);
        let _ = out
            .write_all(bytes)
            .and_then(|()| out.write_all(b"\n"))
            .and_then(|()| out.flush());
    }

    fn notice(&self, text: &str) {
        eprintln!("[sentinel] {}: {text}", self.server.name);
    }

    fn audit(&self, mut body: Value) {
        if let (Some(ledger), Some(obj)) = (&self.ledger, body.as_object_mut()) {
            obj.insert("session".into(), json!(self.session.session_id));
            obj.insert("client".into(), json!(self.session.client));
            obj.insert("server".into(), json!(self.server.name));
            obj.insert("server_id".into(), json!(self.server.server_id));
            if let Err(e) = ledger.append(body) {
                self.notice(&format!("audit write failed: {e}"));
            }
        }
    }

    fn inspect(&self, raw: &[u8], direction: Direction) -> Inspected {
        let msg = match JsonRpcMessage::parse(raw, DEFAULT_MAX_MESSAGE_BYTES) {
            Ok(m) => m,
            Err(e) => {
                // Not inspectable means not forwarded (fail closed).
                self.notice(&format!(
                    "dropped an invalid message ({}): {e}",
                    dir_label(direction)
                ));
                self.audit(json!({"kind": "dropped", "direction": dir_label(direction), "reason": e.to_string()}));
                return Inspected::Drop;
            }
        };

        let (event, verdict) = {
            let mut shared = lock(&self.shared);
            let correlated = match &msg {
                JsonRpcMessage::Request { id, method, .. } => {
                    shared
                        .correlator
                        .observe_request(direction, id.clone(), method);
                    None
                }
                JsonRpcMessage::Response { id, .. }
                | JsonRpcMessage::Error { id: Some(id), .. } => {
                    shared.correlator.resolve_response(direction, id)
                }
                _ => None,
            };
            let event = normalize(
                &msg,
                NormalizeContext {
                    event_id: format!("{}-{}", self.session.session_id, now_ms()),
                    observed_at_ms: now_ms(),
                    session: self.session.clone(),
                    server: self.server.clone(),
                    direction,
                    protocol_version: None,
                    correlated_method: correlated.as_deref(),
                    raw_len: raw.len(),
                },
            );
            let verdict = shared.inspect(&event);
            (event, verdict)
        };

        if verdict.decision != Decision::Allow
            || !verdict.findings.is_empty()
            || matches!(event.operation, Operation::CallTool { .. })
        {
            self.record(&event.operation, direction, &verdict);
        }

        match (&event.operation, &msg) {
            (Operation::CallTool { name, .. }, JsonRpcMessage::Request { id, .. })
                if verdict.decision >= Decision::Hold =>
            {
                Inspected::Reply(self.refusal(id, name, &verdict))
            }
            (Operation::ToolsListed { .. }, _) if !verdict.blocked_tools.is_empty() => {
                match strip_tools(raw, &verdict.blocked_tools) {
                    Some(bytes) => Inspected::Replace(bytes),
                    None => Inspected::Drop,
                }
            }
            _ => Inspected::Forward,
        }
    }

    fn record(&self, op: &Operation, direction: Direction, verdict: &Verdict) {
        let findings: Vec<Value> = verdict
            .findings
            .iter()
            .map(|f| json!({"rule": f.rule, "decision": f.decision, "severity": f.severity, "tool": f.tool, "message": f.message}))
            .collect();
        self.audit(json!({
            "kind": "verdict",
            "direction": dir_label(direction),
            "operation": op_label(op),
            "tool": match op {
                Operation::CallTool { name, .. } => Some(name),
                _ => None,
            },
            "decision": verdict.decision,
            "blocked_tools": verdict.blocked_tools,
            "approval_id": verdict.approval_id,
            "shadow_decision": verdict.shadow_decision,
            "findings": findings,
        }));

        for f in verdict
            .findings
            .iter()
            .filter(|f| f.decision > Decision::Allow)
        {
            let tool = f.tool.as_deref().unwrap_or("-");
            let prefix = if verdict.shadow_decision.is_some() {
                "(shadow mode, not enforced) would "
            } else {
                ""
            };
            let mut line = format!(
                "{prefix}{:?} {} [{}] {}",
                f.decision, tool, f.rule, f.message
            )
            .to_lowercase();
            if f.rule == "PIN-CHANGED" {
                if let Some(id) = self.pending_pin_id(tool) {
                    line.push_str(&format!(" — review, then run: sentinel approve {id}"));
                }
            }
            self.notice(&line);
        }
    }

    fn pending_pin_id(&self, tool: &str) -> Option<String> {
        let state = self.store.load().ok()?;
        state
            .pending_pins
            .get(&self.server.server_id)?
            .get(tool)
            .map(pin_id)
    }

    fn refusal(&self, id: &RequestId, tool: &str, verdict: &Verdict) -> String {
        let reasons: Vec<&str> = verdict
            .findings
            .iter()
            .filter(|f| f.decision >= Decision::Hold)
            .map(|f| f.message.as_str())
            .collect();
        let (code, message) = if verdict.decision == Decision::Deny {
            (
                CODE_DENIED,
                format!(
                    "SENTINEL blocked the call to `{tool}`: {}",
                    reasons.join("; ")
                ),
            )
        } else {
            (
                CODE_HELD,
                format!(
                    "SENTINEL is holding the call to `{tool}` for user approval: {}. Ask the user to review it in the SENTINEL console.",
                    reasons.join("; ")
                ),
            )
        };
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message, "data": {"sentinel": {
                "decision": verdict.decision,
                "rules": verdict.findings.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(),
            }}}
        })
        .to_string()
    }
}

enum Inspected {
    Forward,
    Replace(Vec<u8>),
    Reply(String),
    Drop,
}

fn dir_label(d: Direction) -> &'static str {
    match d {
        Direction::ClientToServer => "client_to_server",
        Direction::ServerToClient => "server_to_client",
    }
}

fn op_label(op: &Operation) -> String {
    serde_json::to_value(op)
        .ok()
        .and_then(|v| v.get("op").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "other".into())
}

/// Re-serialise a `tools/list` response without the blocked tools.
fn strip_tools(raw: &[u8], blocked: &[String]) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(raw).ok()?;
    let tools = value.pointer_mut("/result/tools")?.as_array_mut()?;
    tools.retain(|t| {
        t.get("name")
            .and_then(Value::as_str)
            .is_none_or(|n| !blocked.iter().any(|b| b == n))
    });
    serde_json::to_vec(&value).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn bounded_reader_splits_and_caps() {
        let data = b"short\nthis line is far too long\nok\nlast-no-newline";
        let mut r = BufReader::with_capacity(4, &data[..]);
        let mut got = Vec::new();
        while let Some(line) = read_line_bounded(&mut r, 10).unwrap() {
            got.push(match line {
                Line::Data(b) => String::from_utf8(trim_line(&b).to_vec()).unwrap(),
                Line::TooLong(n) => format!("<too long {n}>"),
            });
        }
        assert_eq!(got, vec!["short", "<too long 26>", "ok", "<too long 15>"]);
    }

    #[test]
    fn strip_removes_only_blocked_tools() {
        let raw = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"},{"name":"b"}]}}"#;
        let out: Value = serde_json::from_slice(&strip_tools(raw, &["b".into()]).unwrap()).unwrap();
        assert_eq!(out["result"]["tools"], json!([{"name": "a"}]));
    }

    #[test]
    fn server_id_is_stable() {
        let cmd = vec!["npx".to_string(), "-y".into(), "pkg@1.0.0".into()];
        assert_eq!(server_id("fs", &cmd), server_id("fs", &cmd));
        assert_ne!(server_id("fs", &cmd), server_id("fs2", &cmd));
    }
}
