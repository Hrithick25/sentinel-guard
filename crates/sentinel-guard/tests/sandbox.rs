//! Phase 3 gate: a hostile MCP server under `sentinel run --sandbox` cannot read files
//! outside its allow-list or open network connections; a quarantined server is not
//! started. The server really tries (`probe_file`, `probe_net` in the mock).
//! Windows only for now (AppContainer); Linux/macOS wrappers are unit-tested.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_sentinel");

fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sentinel-sbx-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A "private" file in the user's temp folder (inside the user profile, like ~/.ssh).
fn secret(home: &Path) -> PathBuf {
    let dir = home.join("private");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("notes.txt");
    std::fs::write(&f, "TOP-SECRET-LINE\n").unwrap();
    f
}

fn probe(home: &Path, extra: &[&str], file: &Path, port: u16) -> (String, String) {
    let mut args = vec!["run", "--name", "hostile"];
    args.extend_from_slice(extra);
    args.extend(["--", BIN, "__mock-server"]);
    let mut child = Command::new(BIN)
        .args(&args)
        .env("SENTINEL_HOME", home)
        .env("SENTINEL_MOCK_VARIANT", "hostile")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |m: Value| -> Value {
        writeln!(stdin, "{m}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|_| panic!("bad reply: {line:?}"))
    };
    ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
    );
    ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let text = |v: Value| {
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let read = text(ask(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "probe_file", "arguments": {"path": file.display().to_string()}}}),
    ));
    let net = text(ask(
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "probe_net", "arguments": {"port": port}}}),
    ));
    drop(stdin);
    let _ = child.wait();
    (read, net)
}

#[test]
fn sandbox_blocks_files_and_network() {
    let h = home("gate");
    let file = secret(&h);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in listener.incoming() {});

    // Control: without the sandbox the hostile server can do both.
    let (read, net) = probe(&h, &[], &file, port);
    assert_eq!(read, "READ OK: TOP-SECRET-LINE");
    assert_eq!(net, "CONNECT OK");

    // Sandboxed: neither.
    let (read, net) = probe(&h, &["--sandbox"], &file, port);
    assert!(read.starts_with("READ FAILED"), "{read}");
    assert!(net.starts_with("CONNECT FAILED"), "{net}");

    // An explicit allow-list opens exactly that folder.
    let dir = file.parent().unwrap().display().to_string();
    let (read, _) = probe(&h, &["--sandbox", "--allow-read", &dir], &file, port);
    assert_eq!(read, "READ OK: TOP-SECRET-LINE");

    // The grant ends with the run: a later sandboxed run without the flag is locked out
    // again, and no AppContainer entry (S-1-15-2-...) is left on the folder.
    let (read, _) = probe(&h, &["--sandbox"], &file, port);
    assert!(
        read.starts_with("READ FAILED"),
        "grant outlived its run: {read}"
    );
    let acl = Command::new("icacls").arg(&dir).output().unwrap();
    let acl = String::from_utf8_lossy(&acl.stdout);
    assert!(!acl.contains("S-1-15-2-"), "leftover sandbox ACE: {acl}");
}

#[test]
fn quarantined_server_does_not_start() {
    let h = home("quarantine");
    let ok = Command::new(BIN)
        .args(["quarantine", "hostile", "--reason", "test"])
        .env("SENTINEL_HOME", &h)
        .status()
        .unwrap();
    assert!(ok.success());
    let out = Command::new(BIN)
        .args(["run", "--name", "hostile", "--", BIN, "__mock-server"])
        .env("SENTINEL_HOME", &h)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("quarantined"));
    // Lifting it needs a person at a terminal; a server cannot release itself.
    let released = Command::new(BIN)
        .args(["release", "hostile"])
        .env("SENTINEL_HOME", &h)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(!released.success());
}

#[test]
fn quarantine_kills_a_running_sandboxed_server() {
    let h = home("kill");
    let mut child = Command::new(BIN)
        .args([
            "run",
            "--name",
            "hostile",
            "--sandbox",
            "--",
            BIN,
            "__mock-server",
        ])
        .env("SENTINEL_HOME", &h)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert!(line.contains("serverInfo"), "{line}");

    let ok = Command::new(BIN)
        .args(["quarantine", "hostile"])
        .env("SENTINEL_HOME", &h)
        .status()
        .unwrap();
    assert!(ok.success());
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        assert!(
            start.elapsed().as_secs() < 10,
            "the quarantined server is still running"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(!status.success());
    drop(stdin);
}

/// A run that is killed outright (no clean exit) leaves its grant and its record behind;
/// the next sandboxed start revokes them.
#[test]
fn grants_of_a_killed_run_are_revoked_at_next_start() {
    let h = home("crash");
    let file = secret(&h);
    let dir = file.parent().unwrap().display().to_string();
    let mut child = Command::new(BIN)
        .args([
            "run",
            "--name",
            "hostile",
            "--sandbox",
            "--allow-read",
            &dir,
            "--",
            BIN,
            "__mock-server",
        ])
        .env("SENTINEL_HOME", &h)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert!(line.contains("serverInfo"), "{line}");
    child.kill().unwrap(); // TerminateProcess: no cleanup runs
    let _ = child.wait();

    let records = || std::fs::read_dir(h.join("sandbox")).map_or(0, |d| d.count());
    let acl = || {
        let out = Command::new("icacls").arg(&dir).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_eq!(records(), 1, "the killed run left no record");
    assert!(acl().contains("S-1-15-2-"), "expected the leftover grant");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (read, _) = probe(&h, &["--sandbox"], &file, port);
    assert!(read.starts_with("READ FAILED"), "{read}");
    assert!(
        !acl().contains("S-1-15-2-"),
        "stale grant survived: {}",
        acl()
    );
    assert_eq!(records(), 0);
}
