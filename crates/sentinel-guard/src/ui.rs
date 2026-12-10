//! `sentinel ui`: a local approval page for held calls and changed tool definitions.
//!
//! Plain std HTTP/1.1 on 127.0.0.1, one request at a time. It never listens on another
//! interface. Defences, because any web page the user visits can send requests to
//! localhost:
//! - every path starts with a random 128-bit token printed only to the terminal;
//! - the Host header must be 127.0.0.1:PORT or localhost:PORT (DNS rebinding);
//! - a POST must carry a matching Origin header when the browser sends one (CSRF);
//! - responses forbid framing, scripts and outside resources (CSP);
//! - everything shown is HTML-escaped: tool descriptions are written by MCP servers,
//!   i.e. possibly by an attacker.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use crate::paths;
use crate::state::{pin_id, Approved, FileStore};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024;

pub fn run(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).map_err(|e| e.to_string())?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    println!("SENTINEL approvals: http://127.0.0.1:{port}/{token}/");
    println!("Open that address in your browser. Press Ctrl+C to stop.");
    let server = Server { port, token };
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = server.handle(s) {
                    eprintln!("[sentinel ui] {e}");
                }
            }
            Err(e) => eprintln!("[sentinel ui] {e}"),
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    body: String,
}

pub(crate) struct Server {
    pub(crate) port: u16,
    pub(crate) token: String,
}

impl Server {
    fn handle(&self, mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let response = match read_request(&mut stream) {
            Ok(req) => self.respond(&req),
            Err(status) => plain(status, "bad request"),
        };
        stream.write_all(&response)?;
        stream.flush()
    }

    fn respond(&self, req: &Request) -> Vec<u8> {
        let allowed_hosts = [
            format!("127.0.0.1:{}", self.port),
            format!("localhost:{}", self.port),
        ];
        if !req
            .host
            .as_ref()
            .is_some_and(|h| allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
        {
            return plain("421 Misdirected Request", "wrong host");
        }
        let Some(rest) = req.path.strip_prefix('/').and_then(|p| p.split_once('/')) else {
            return plain("404 Not Found", "not found");
        };
        if !constant_time_eq(rest.0.as_bytes(), self.token.as_bytes()) {
            return plain("404 Not Found", "not found");
        }
        let base = format!("/{}/", self.token);
        match (req.method.as_str(), rest.1) {
            ("GET", "") => html("200 OK", &self.page(None)),
            ("POST", "approve") => {
                if let Some(origin) = &req.origin {
                    let ok = allowed_hosts
                        .iter()
                        .any(|h| origin.eq_ignore_ascii_case(&format!("http://{h}")));
                    if !ok {
                        return plain("403 Forbidden", "cross-origin request refused");
                    }
                }
                let Some(id) = form_value(&req.body, "id") else {
                    return plain("400 Bad Request", "missing id");
                };
                let store = FileStore::new(paths::state_file());
                let message = match store.approve(&id) {
                    Ok(Some(Approved::Call { tool })) => {
                        format!("Approved this exact call to {tool}. Ask the agent to retry it.")
                    }
                    Ok(Some(Approved::Pin { server_id, tool })) => format!(
                        "Accepted the new definition of {tool} on {server_id}. It reappears after the client reloads its tools."
                    ),
                    Ok(None) => format!("Nothing is waiting with id {id}."),
                    Err(e) => format!("Could not update the state file: {e}"),
                };
                html("200 OK", &self.page(Some(&message)))
            }
            ("GET", "approve") => redirect(&base),
            _ => plain("404 Not Found", "not found"),
        }
    }

    fn page(&self, notice: Option<&str>) -> String {
        let action = format!("/{}/approve", self.token);
        let mut body = String::new();
        if let Some(n) = notice {
            body.push_str(&format!("<p class=notice>{}</p>", esc(n)));
        }
        match FileStore::new(paths::state_file()).load() {
            Err(e) => body.push_str(&format!(
                "<p class=notice>Cannot read the state file: {}</p>",
                esc(&e)
            )),
            Ok(state) => {
                let mut any = false;
                for call in &state.pending_calls {
                    any = true;
                    let reasons: String = call
                        .reasons
                        .iter()
                        .map(|r| format!("<li>{}</li>", esc(r)))
                        .collect();
                    body.push_str(&format!(
                        "<section><h2>Held call: <code>{}</code></h2><p class=meta>server {} · id <code>{}</code></p>\
                         <ul>{reasons}</ul>{}</section>",
                        esc(&call.tool),
                        esc(&call.server_id),
                        esc(&call.approval_id),
                        button(&action, &call.approval_id, "Allow this exact call once more"),
                    ));
                }
                for (server, tools) in &state.pending_pins {
                    for (tool, pin) in tools {
                        any = true;
                        let id = pin_id(pin);
                        let def = serde_json::to_string_pretty(&pin.definition).unwrap_or_default();
                        let old = state
                            .pins
                            .get(server)
                            .and_then(|t| t.get(tool))
                            .map(|p| {
                                serde_json::to_string_pretty(&p.definition).unwrap_or_default()
                            })
                            .unwrap_or_default();
                        body.push_str(&format!(
                            "<section><h2>Changed tool: <code>{}</code></h2><p class=meta>server {} · id <code>{}</code></p>\
                             <div class=cols><div><h3>Approved before</h3><pre>{}</pre></div>\
                             <div><h3>Now</h3><pre>{}</pre></div></div>{}</section>",
                            esc(tool),
                            esc(server),
                            esc(&id),
                            esc(&old),
                            esc(&def),
                            button(&action, &id, "Accept the new definition"),
                        ));
                    }
                }
                if !any {
                    body.push_str("<p>Nothing is waiting for approval.</p>");
                }
            }
        }
        format!(
            "<!doctype html><html lang=en><head><meta charset=utf-8><title>SENTINEL approvals</title>\
             <meta name=viewport content=\"width=device-width,initial-scale=1\"><style>{CSS}</style></head>\
             <body><header><h1>SENTINEL approvals</h1><a href=\"/{}/\">Refresh</a></header><main>{body}</main>\
             <footer>Approve only what you recognise. An approval covers one exact call, or one exact tool definition.</footer>\
             </body></html>",
            self.token
        )
    }
}

const CSS: &str = "body{font:15px/1.5 system-ui,sans-serif;margin:0;color:#1b1f24;background:#f6f7f9}\
header{display:flex;justify-content:space-between;align-items:center;padding:12px 24px;background:#fff;border-bottom:1px solid #dde1e6}\
h1{font-size:18px;margin:0}main{max-width:960px;margin:24px auto;padding:0 16px}\
section{background:#fff;border:1px solid #dde1e6;border-radius:8px;padding:16px 20px;margin-bottom:16px}\
h2{font-size:16px;margin:0 0 4px}h3{font-size:13px;margin:8px 0 4px;color:#57606a}.meta{color:#57606a;margin:0 0 8px;font-size:13px}\
pre{background:#f6f8fa;padding:8px;overflow:auto;max-height:320px;white-space:pre-wrap;word-break:break-word;font-size:12px}\
.cols{display:grid;grid-template-columns:1fr 1fr;gap:12px}.notice{background:#fff8c5;border:1px solid #e3c96b;padding:8px 12px;border-radius:6px}\
button{font:inherit;padding:6px 14px;border-radius:6px;border:1px solid #1f6feb;background:#1f6feb;color:#fff;cursor:pointer}\
footer{max-width:960px;margin:0 auto 32px;padding:0 16px;color:#57606a;font-size:13px}";

fn button(action: &str, id: &str, label: &str) -> String {
    format!(
        "<form method=post action=\"{}\"><input type=hidden name=id value=\"{}\"><button>{}</button></form>",
        esc(action),
        esc(id),
        esc(label)
    )
}

fn read_request(stream: &mut TcpStream) -> Result<Request, &'static str> {
    let mut reader = BufReader::new(stream.take((MAX_HEADER_BYTES + MAX_BODY_BYTES) as u64));
    let mut line = String::new();
    let mut header_bytes = 0;
    reader.read_line(&mut line).map_err(|_| "400 Bad Request")?;
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or("400 Bad Request")?.to_owned();
    let path = parts.next().ok_or("400 Bad Request")?.to_owned();
    let (mut host, mut origin, mut length) = (None, None, 0usize);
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
                "host" => host = Some(v),
                "origin" => origin = Some(v),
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
    Ok(Request {
        method,
        path,
        host,
        origin,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn form_value(body: &str, key: &str) -> Option<String> {
    body.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| {
            v.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(64)
                .collect()
        })
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn headers(status: &str, content_type: &str, len: usize, extra: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\
         Cache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n{extra}\r\n"
    )
}

fn html(status: &str, body: &str) -> Vec<u8> {
    let mut r = headers(status, "text/html; charset=utf-8", body.len(), "").into_bytes();
    r.extend_from_slice(body.as_bytes());
    r
}

fn plain(status: &str, body: &str) -> Vec<u8> {
    let mut r = headers(status, "text/plain; charset=utf-8", body.len(), "").into_bytes();
    r.extend_from_slice(body.as_bytes());
    r
}

fn redirect(to: &str) -> Vec<u8> {
    headers(
        "303 See Other",
        "text/plain",
        0,
        &format!("Location: {to}\r\n"),
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, host: &str, origin: Option<&str>, body: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            host: Some(host.into()),
            origin: origin.map(Into::into),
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
    fn token_host_and_origin_are_enforced() {
        let s = Server {
            port: 4100,
            token: "abc123".into(),
        };
        assert!(
            status(&s.respond(&req("GET", "/wrong/", "127.0.0.1:4100", None, ""))).contains("404")
        );
        assert!(
            status(&s.respond(&req("GET", "/abc123/", "evil.example:4100", None, "")))
                .contains("421")
        );
        assert!(status(&s.respond(&req(
            "POST",
            "/abc123/approve",
            "127.0.0.1:4100",
            Some("http://evil.example"),
            "id=x"
        )))
        .contains("403"));
    }

    #[test]
    fn escapes_and_sanitizes() {
        assert_eq!(
            esc("<img src=x onerror=\"a\">"),
            "&lt;img src=x onerror=&quot;a&quot;&gt;"
        );
        assert_eq!(
            form_value("id=ab%3Ccd&x=1", "id").as_deref(),
            Some("ab3Ccd")
        );
    }
}
