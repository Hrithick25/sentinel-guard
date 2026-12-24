//! `sentinel ui`: the local web console and the API behind it (also used by the Python SDK).
//!
//! Plain std HTTP/1.1 on 127.0.0.1 only, one thread per connection. Any web page the user
//! visits can send requests to localhost, so:
//! - every request needs a random 128-bit token, compared in constant time. The **admin
//!   token** opens the console (`/<token>/`) and every endpoint; it is made at each start,
//!   shown only on a terminal and never written to disk (`SENTINEL_ADMIN_TOKEN` sets it
//!   for a service). The **API token** in `$SENTINEL_HOME/api_token` is for SDK clients,
//!   i.e. agent processes: it can inspect and read the status, never approve or change policy;
//! - the Host header must be 127.0.0.1:PORT or localhost:PORT (DNS rebinding);
//! - writes need `Content-Type: application/json` (no simple cross-site form posts) and,
//!   when the browser sends one, a matching Origin header (CSRF);
//! - responses forbid framing and outside resources; scripts only from this origin (CSP);
//! - the console builds every element with textContent: tool descriptions and audit
//!   messages are written by MCP servers, i.e. possibly by an attacker.
//!
//! `$SENTINEL_HOME/api.json` records the port so local SDK clients can find the server.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use sentinel_engine::Policy;
use serde_json::{json, Value};

use crate::paths;
use crate::sessions::{open_ledger, Sessions};
use crate::state::{pin_id, Approved, FileStore};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 512 * 1024;
pub const DEFAULT_PORT: u16 = 47615;

const INDEX_HTML: &str = include_str!("../assets/console.html");
const APP_JS: &str = include_str!("../assets/console.js");
const APP_CSS: &str = include_str!("../assets/console.css");

pub fn run(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("bind 127.0.0.1:{port}: {e} (is another `sentinel ui` running?)"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = load_or_create_token()?;
    let supplied = std::env::var("SENTINEL_ADMIN_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    if supplied
        .as_ref()
        .is_some_and(|t| t.len() < 32 || !t.chars().all(|c| c.is_ascii_alphanumeric()))
    {
        return Err("SENTINEL_ADMIN_TOKEN must be at least 32 letters and digits".into());
    }
    let show = supplied.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdout());
    let admin = match supplied {
        Some(t) => t,
        None => random_token()?,
    };
    let dir = paths::data_dir();
    paths::write_private(
        &dir.join("api.json"),
        json!({"port": port, "pid": std::process::id()})
            .to_string()
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    if show {
        println!("SENTINEL console: http://127.0.0.1:{port}/{admin}/");
        println!("  This address can approve calls. Do not give it to an agent.");
    } else {
        println!("SENTINEL console: run `sentinel ui` in a terminal to see its address.");
    }
    println!(
        "API: http://127.0.0.1:{port}/api/ (token in {})",
        dir.join("api_token").display()
    );
    println!("Press Ctrl+C to stop.");
    let app = Arc::new(App::new(port, token, admin));
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let app = Arc::clone(&app);
                std::thread::spawn(move || {
                    if let Err(e) = app.handle(s) {
                        eprintln!("[sentinel ui] {e}");
                    }
                });
            }
            Err(e) => eprintln!("[sentinel ui] {e}"),
        }
    }
    Ok(())
}

fn load_or_create_token() -> Result<String, String> {
    let dir = paths::data_dir();
    paths::create_private_dir(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("api_token");
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_owned();
        if t.len() >= 32 && t.chars().all(|c| c.is_ascii_hexdigit()) {
            paths::restrict(&path);
            return Ok(t);
        }
    }
    let token = random_token()?;
    paths::write_private(&path, token.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(token)
}

fn random_token() -> Result<String, String> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).map_err(|e| e.to_string())?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

// ── HTTP plumbing ───────────────────────────────────────────────────────────

pub(crate) struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub authorization: Option<String>,
    pub content_type: Option<String>,
    pub body: String,
}

fn read_request(stream: &mut TcpStream) -> Result<Request, &'static str> {
    let mut reader = BufReader::new(stream.take((MAX_HEADER_BYTES + MAX_BODY_BYTES) as u64));
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|_| "400 Bad Request")?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("400 Bad Request")?.to_owned();
    let target = parts.next().ok_or("400 Bad Request")?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut req = Request {
        method,
        path: path.to_owned(),
        query: query.to_owned(),
        host: None,
        origin: None,
        authorization: None,
        content_type: None,
        body: String::new(),
    };
    let (mut header_bytes, mut length) = (0usize, 0usize);
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).map_err(|_| "400 Bad Request")?;
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err("431 Request Header Fields Too Large");
        }
        let h = h.trim_end();
        if n == 0 || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let v = v.trim().to_owned();
            match k.trim().to_ascii_lowercase().as_str() {
                "host" => req.host = Some(v),
                "origin" => req.origin = Some(v),
                "authorization" => req.authorization = Some(v),
                "content-type" => req.content_type = Some(v.to_ascii_lowercase()),
                "content-length" => length = v.parse().map_err(|_| "400 Bad Request")?,
                _ => {}
            }
        }
    }
    if length > MAX_BODY_BYTES {
        return Err("413 Payload Too Large");
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|_| "400 Bad Request")?;
    req.body = String::from_utf8_lossy(&body).into_owned();
    Ok(req)
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        kv.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

const SECURITY_HEADERS: &str = "Cache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'\r\n";

fn response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{SECURITY_HEADERS}\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn plain(status: &str, body: &str) -> Vec<u8> {
    response(status, "text/plain; charset=utf-8", body.as_bytes())
}

fn json_resp(status: &str, v: &Value) -> Vec<u8> {
    response(status, "application/json", v.to_string().as_bytes())
}

fn api_error(status: &str, message: &str) -> Vec<u8> {
    json_resp(status, &json!({"error": message}))
}

// ── the app ─────────────────────────────────────────────────────────────────

pub(crate) struct App {
    pub(crate) port: u16,
    /// Inspect only.
    pub(crate) token: String,
    pub(crate) admin: String,
    sessions: Sessions,
}

impl App {
    pub(crate) fn new(port: u16, token: String, admin: String) -> Self {
        Self {
            port,
            token,
            admin,
            sessions: Sessions::new("sdk"),
        }
    }

    fn handle(&self, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let response = match read_request(&mut stream) {
            Ok(req) => self.respond(&req),
            Err(status) => plain(status, "bad request"),
        };
        stream.write_all(&response)?;
        stream.flush()
    }

    fn allowed_hosts(&self) -> [String; 2] {
        [
            format!("127.0.0.1:{}", self.port),
            format!("localhost:{}", self.port),
        ]
    }

    pub(crate) fn respond(&self, req: &Request) -> Vec<u8> {
        let hosts = self.allowed_hosts();
        if !req
            .host
            .as_ref()
            .is_some_and(|h| hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
        {
            return plain("421 Misdirected Request", "wrong host");
        }
        if let Some(origin) = &req.origin {
            if !hosts
                .iter()
                .any(|h| origin.eq_ignore_ascii_case(&format!("http://{h}")))
            {
                return plain("403 Forbidden", "cross-origin request refused");
            }
        }
        if let Some(api_path) = req.path.strip_prefix("/api/") {
            let bearer = req
                .authorization
                .as_deref()
                .and_then(|a| a.strip_prefix("Bearer "))
                .unwrap_or_default();
            let bearer = bearer.trim().as_bytes();
            let admin = constant_time_eq(bearer, self.admin.as_bytes());
            if !admin && !constant_time_eq(bearer, self.token.as_bytes()) {
                return api_error("401 Unauthorized", "missing or wrong API token");
            }
            if !admin
                && !matches!(
                    (req.method.as_str(), api_path),
                    ("POST", "inspect") | ("GET", "status")
                )
            {
                return api_error("403 Forbidden", "this needs the admin token");
            }
            if req.method != "GET"
                && !req
                    .content_type
                    .as_deref()
                    .is_some_and(|c| c.starts_with("application/json"))
            {
                return api_error("415 Unsupported Media Type", "send application/json");
            }
            let body: Value = if req.body.trim().is_empty() {
                Value::Null
            } else {
                match serde_json::from_str(&req.body) {
                    Ok(v) => v,
                    Err(e) => return api_error("400 Bad Request", &format!("invalid JSON: {e}")),
                }
            };
            return self.api(req.method.as_str(), api_path, &req.query, &body);
        }
        // Console page and assets: /<token>/, /<token>/app.js, /<token>/app.css
        let Some((tok, rest)) = req.path.strip_prefix('/').and_then(|p| p.split_once('/')) else {
            return plain("404 Not Found", "not found");
        };
        if !constant_time_eq(tok.as_bytes(), self.admin.as_bytes()) || req.method != "GET" {
            return plain("404 Not Found", "not found");
        }
        match rest {
            "" => response("200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes()),
            "app.js" => response(
                "200 OK",
                "text/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            ),
            "app.css" => response("200 OK", "text/css; charset=utf-8", APP_CSS.as_bytes()),
            _ => plain("404 Not Found", "not found"),
        }
    }

    fn api(&self, method: &str, path: &str, query: &str, body: &Value) -> Vec<u8> {
        let result = match (method, path) {
            ("GET", "status") => Ok(self.status()),
            ("GET", "pending") => pending(),
            ("POST", "approve") => approve(body),
            ("GET", "log") => log(query),
            ("GET", "verify") => verify(),
            ("GET", "servers") => Ok(servers()),
            ("POST", "quarantine") => set_quarantine(body),
            ("GET", "policy") => {
                serde_json::to_value(crate::policy_file::load()).map_err(|e| e.to_string())
            }
            ("PUT", "policy") => put_policy(body),
            ("POST", "inspect") => self.sessions.inspect(body),
            ("GET", "sessions") => Ok(self.sessions.summary()),
            _ => return api_error("404 Not Found", "no such endpoint"),
        };
        match result {
            Ok(v) => json_resp("200 OK", &v),
            Err(e) => api_error("400 Bad Request", &e),
        }
    }

    fn status(&self) -> Value {
        let state = FileStore::new(paths::state_file())
            .load()
            .unwrap_or_default();
        let pending_changes: usize = state.pending_pins.values().map(|t| t.len()).sum();
        let ledger = open_ledger().and_then(|l| l.verify().ok());
        let model = std::env::var_os("SENTINEL_MODEL_DIR").is_some()
            || paths::data_dir()
                .join("models")
                .join("t1")
                .join("model.int8.onnx")
                .is_file();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "data_dir": paths::data_dir().display().to_string(),
            "policy": crate::policy_file::load(),
            "pending_calls": state.pending_calls.len(),
            "pending_changes": pending_changes,
            "pinned_tools": state.pins.values().map(|t| t.len()).sum::<usize>(),
            "approved_calls": state.grants.len(),
            "audit": ledger.map(|r| json!({"ok": r.ok, "records": r.records, "head": r.head})),
            "classifier_model_present": model,
            "sdk_sessions": self.sessions.len(),
        })
    }
}

fn servers() -> Value {
    let mut inv = crate::install::inventory(&crate::install::discover());
    let quarantined = FileStore::new(paths::state_file())
        .load()
        .map(|s| s.quarantined)
        .unwrap_or_default();
    for client in inv.as_array_mut().into_iter().flatten() {
        for s in client["servers"].as_array_mut().into_iter().flatten() {
            let reason = s["name"].as_str().and_then(|n| quarantined.get(n)).cloned();
            s["quarantined"] = json!(reason);
        }
    }
    json!({"clients": inv, "quarantined": quarantined})
}

/// `{"name": "...", "quarantined": true|false, "reason": "..."}`
fn set_quarantine(body: &Value) -> Result<Value, String> {
    let name: String = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or("missing `name`")?
        .chars()
        .take(128)
        .collect();
    let on = body
        .get("quarantined")
        .and_then(Value::as_bool)
        .ok_or("missing `quarantined`")?;
    let reason: String = body
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("quarantined from the console")
        .chars()
        .take(200)
        .collect();
    FileStore::new(paths::state_file())
        .update(|s| {
            if on {
                s.quarantined.insert(name.clone(), reason);
            } else {
                s.quarantined.remove(&name);
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(json!({"name": name, "quarantined": on}))
}

fn pending() -> Result<Value, String> {
    let state = FileStore::new(paths::state_file()).load()?;
    let calls: Vec<Value> = state
        .pending_calls
        .iter()
        .map(|c| json!({"kind": "call", "id": c.approval_id, "tool": c.tool, "server_id": c.server_id, "reasons": c.reasons}))
        .collect();
    let mut changes = Vec::new();
    for (server, tools) in &state.pending_pins {
        for (tool, pin) in tools {
            let before = state
                .pins
                .get(server)
                .and_then(|t| t.get(tool))
                .map(|p| p.definition.clone());
            changes.push(json!({"kind": "change", "id": pin_id(pin), "tool": tool, "server_id": server, "before": before, "after": pin.definition}));
        }
    }
    Ok(json!({"calls": calls, "changes": changes}))
}

fn approve(body: &Value) -> Result<Value, String> {
    let id: String = body
        .get("id")
        .and_then(Value::as_str)
        .ok_or("missing `id`")?
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(64)
        .collect();
    match FileStore::new(paths::state_file())
        .approve(&id)
        .map_err(|e| e.to_string())?
    {
        Some(Approved::Call { tool }) => Ok(
            json!({"approved": "call", "tool": tool, "message": format!("Approved one matching retry of {tool}.")}),
        ),
        Some(Approved::Pin { server_id, tool }) => Ok(
            json!({"approved": "change", "tool": tool, "server_id": server_id, "message": format!("Accepted the new definition of {tool}. It reappears after the client reloads its tools.")}),
        ),
        None => Err(format!("nothing is waiting with id {id}")),
    }
}

fn log(query: &str) -> Result<Value, String> {
    let limit: usize = query_param(query, "limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .min(1000);
    let after: Option<u64> = query_param(query, "after").and_then(|v| v.parse().ok());
    let Some(ledger) = open_ledger() else {
        return Ok(json!([]));
    };
    let records = ledger.records().map_err(|e| e.to_string())?;
    let picked: Vec<Value> = records
        .iter()
        .filter(|r| after.is_none_or(|a| r.seq > a))
        .rev()
        .take(limit)
        .map(|r| json!({"seq": r.seq, "ts_ms": r.ts_ms, "body": r.body}))
        .collect();
    Ok(Value::Array(picked))
}

fn verify() -> Result<Value, String> {
    let Some(ledger) = open_ledger() else {
        return Ok(json!({"ok": true, "records": 0, "head": null}));
    };
    serde_json::to_value(ledger.verify().map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn put_policy(body: &Value) -> Result<Value, String> {
    let mut policy: Policy = crate::policy_file::load();
    if let Some(p) = body.get("preset") {
        policy.preset = serde_json::from_value(p.clone()).map_err(|_| "unknown preset")?;
    }
    if let Some(m) = body.get("mode") {
        policy.mode = serde_json::from_value(m.clone()).map_err(|_| "unknown mode")?;
    }
    if let Some(h) = body.get("allow_hosts") {
        let hosts: Vec<String> = serde_json::from_value(h.clone())
            .map_err(|_| "allow_hosts must be a list of strings")?;
        let valid = |h: &str| {
            let h = h.strip_prefix("*.").unwrap_or(h);
            !h.is_empty()
                && h.len() <= 253
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        };
        if let Some(bad) = hosts.iter().find(|h| !valid(h)) {
            return Err(format!("not a host name: {bad}"));
        }
        policy.allow_hosts = hosts;
    }
    crate::policy_file::save(&policy)?;
    serde_json::to_value(&policy).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(
        method: &str,
        path: &str,
        auth: Option<&str>,
        origin: Option<&str>,
        ct: Option<&str>,
        body: &str,
    ) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            host: Some("127.0.0.1:4100".into()),
            origin: origin.map(Into::into),
            authorization: auth.map(Into::into),
            content_type: ct.map(Into::into),
            body: body.into(),
        }
    }

    fn status(resp: &[u8]) -> String {
        String::from_utf8_lossy(resp)
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned()
    }

    #[test]
    fn token_host_origin_and_content_type_are_enforced() {
        let app = App::new(4100, "sdk456".into(), "abc123".into());
        assert!(status(&app.respond(&req("GET", "/wrong/", None, None, None, ""))).contains("404"));
        assert!(
            status(&app.respond(&req("GET", "/abc123/", None, None, None, ""))).contains("200")
        );
        let mut r = req("GET", "/abc123/", None, None, None, "");
        r.host = Some("evil.example:4100".into());
        assert!(status(&app.respond(&r)).contains("421"));
        assert!(
            status(&app.respond(&req("GET", "/api/status", None, None, None, ""))).contains("401")
        );
        assert!(status(&app.respond(&req(
            "GET",
            "/api/status",
            Some("Bearer nope"),
            None,
            None,
            ""
        )))
        .contains("401"));
        // The SDK's token inspects; it cannot open the console, approve or change policy.
        let sdk = Some("Bearer sdk456");
        assert!(
            status(&app.respond(&req("GET", "/sdk456/", None, None, None, ""))).contains("404")
        );
        let ct = Some("application/json");
        for (method, path) in [
            ("POST", "/api/approve"),
            ("PUT", "/api/policy"),
            ("POST", "/api/quarantine"),
            ("GET", "/api/pending"),
            ("GET", "/api/log"),
        ] {
            let r = app.respond(&req(method, path, sdk, None, ct, "{}"));
            assert!(status(&r).contains("403"), "{path}");
        }
        let r = app.respond(&req("POST", "/api/inspect", sdk, None, ct, "{}"));
        assert!(status(&r).contains("400"), "reaches the handler");
        // A cross-site page cannot post, even with a guessed token.
        assert!(status(&app.respond(&req(
            "POST",
            "/api/approve",
            Some("Bearer abc123"),
            Some("http://evil.example"),
            Some("application/json"),
            "{}"
        )))
        .contains("403"));
        // A simple form post (no JSON content type) is refused.
        assert!(status(&app.respond(&req(
            "POST",
            "/api/approve",
            Some("Bearer abc123"),
            None,
            Some("application/x-www-form-urlencoded"),
            "id=x"
        )))
        .contains("415"));
    }

    #[test]
    fn query_params() {
        assert_eq!(query_param("limit=5&after=9", "after"), Some("9"));
        assert_eq!(query_param("limit=5", "after"), None);
    }
}
