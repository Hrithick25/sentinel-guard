//! `sentinel install | uninstall | scan`: find MCP client configs and put every stdio
//! server behind `sentinel run` (or take it back out), and audit configs statically.
//!
//! Safety rules: dry-run unless `--apply`; a timestamped backup before every write; only
//! entries with a `command` are touched (remote `url` servers are reported, not changed);
//! everything else in the file is preserved, including key order.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// One MCP client config file and where its servers live inside it.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub client: &'static str,
    pub path: PathBuf,
    /// Key of the server map: `mcpServers` for most clients, `servers` for VS Code.
    pub key: &'static str,
}

/// Known per-user config locations that exist on this machine.
pub fn discover() -> Vec<ClientConfig> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_default();
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let app_support = |sub: &str| -> PathBuf {
        if cfg!(windows) {
            appdata
                .clone()
                .unwrap_or_else(|| home.join("AppData/Roaming"))
                .join(sub)
        } else if cfg!(target_os = "macos") {
            home.join("Library/Application Support").join(sub)
        } else {
            home.join(".config").join(sub)
        }
    };
    let candidates = [
        (
            "claude-desktop",
            app_support("Claude").join("claude_desktop_config.json"),
            "mcpServers",
        ),
        ("claude-code", home.join(".claude.json"), "mcpServers"),
        (
            "cursor",
            home.join(".cursor").join("mcp.json"),
            "mcpServers",
        ),
        (
            "vscode",
            app_support("Code").join("User").join("mcp.json"),
            "servers",
        ),
        (
            "windsurf",
            home.join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            "mcpServers",
        ),
    ];
    candidates
        .into_iter()
        .filter(|(_, p, _)| p.is_file())
        .map(|(client, path, key)| ClientConfig { client, path, key })
        .collect()
}

/// Build a config for an explicit `--config` path, guessing the client from its name.
pub fn explicit(path: PathBuf, client: Option<String>) -> ClientConfig {
    let name = path.to_string_lossy().to_ascii_lowercase();
    let guess = if name.contains("claude_desktop") {
        "claude-desktop"
    } else if name.ends_with(".claude.json") {
        "claude-code"
    } else if name.contains("cursor") {
        "cursor"
    } else if name.contains("windsurf") {
        "windsurf"
    } else if name.contains("code") && name.ends_with("mcp.json") {
        "vscode"
    } else {
        "custom"
    };
    let client: &'static str = match client.as_deref() {
        Some("claude-desktop") => "claude-desktop",
        Some("claude-code") => "claude-code",
        Some("cursor") => "cursor",
        Some("vscode") => "vscode",
        Some("windsurf") => "windsurf",
        Some(_) => "custom",
        None => guess,
    };
    ClientConfig {
        client,
        path,
        key: if client == "vscode" {
            "servers"
        } else {
            "mcpServers"
        },
    }
}

fn is_wrapped(entry: &Value) -> bool {
    let cmd = entry
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let stem = Path::new(cmd)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    stem.eq_ignore_ascii_case("sentinel")
        && entry.pointer("/args/0").and_then(Value::as_str) == Some("run")
}

fn args_of(entry: &Value) -> Vec<String> {
    entry
        .get("args")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The change planned for one server entry.
#[derive(Debug, PartialEq)]
pub enum Change {
    Wrap { server: String },
    Unwrap { server: String },
    AlreadyWrapped { server: String },
    NotWrapped { server: String },
    Remote { server: String },
}

/// Rewrite `doc` in place; returns what changed.
pub fn transform(
    doc: &mut Value,
    cfg: &ClientConfig,
    sentinel_exe: &str,
    wrap: bool,
) -> Vec<Change> {
    let mut changes = Vec::new();
    let Some(servers) = doc.get_mut(cfg.key).and_then(Value::as_object_mut) else {
        return changes;
    };
    for (name, entry) in servers.iter_mut() {
        let server = name.clone();
        if entry.get("command").is_none() {
            changes.push(Change::Remote { server });
            continue;
        }
        match (wrap, is_wrapped(entry)) {
            (true, true) => changes.push(Change::AlreadyWrapped { server }),
            (false, false) => changes.push(Change::NotWrapped { server }),
            (true, false) => {
                let cmd = entry
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let mut args = vec![
                    "run".to_owned(),
                    "--name".into(),
                    name.clone(),
                    "--client".into(),
                    cfg.client.into(),
                    "--".into(),
                    cmd,
                ];
                args.extend(args_of(entry));
                if let Some(obj) = entry.as_object_mut() {
                    obj.insert("command".into(), json!(sentinel_exe));
                    obj.insert("args".into(), json!(args));
                }
                changes.push(Change::Wrap { server });
            }
            (false, true) => {
                let args = args_of(entry);
                if let Some(sep) = args.iter().position(|a| a == "--") {
                    if let (Some(cmd), Some(obj)) = (args.get(sep + 1), entry.as_object_mut()) {
                        obj.insert("command".into(), json!(cmd));
                        obj.insert("args".into(), json!(args[sep + 2..]));
                        changes.push(Change::Unwrap { server });
                    }
                }
            }
        }
    }
    changes
}

pub fn install(configs: &[ClientConfig], apply: bool, wrap: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.to_string_lossy().into_owned();
    if configs.is_empty() {
        println!("No MCP client configs found. Use --config <path> to name one.");
        return Ok(());
    }
    for cfg in configs {
        let text =
            fs::read_to_string(&cfg.path).map_err(|e| format!("{}: {e}", cfg.path.display()))?;
        let mut doc: Value = serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} is not plain JSON ({e}); edit it by hand",
                cfg.path.display()
            )
        })?;
        let changes = transform(&mut doc, cfg, &exe, wrap);
        println!("{} ({})", cfg.path.display(), cfg.client);
        if changes.is_empty() {
            println!("  no MCP servers configured");
            continue;
        }
        for c in &changes {
            let line = match c {
                Change::Wrap { server } => format!("  + {server}: will run behind sentinel"),
                Change::Unwrap { server } => format!("  - {server}: will run directly again"),
                Change::AlreadyWrapped { server } => format!("    {server}: already protected"),
                Change::NotWrapped { server } => format!("    {server}: not wrapped"),
                Change::Remote { server } => {
                    format!("  ! {server}: remote (URL) server; not covered yet (Phase 4 gateway)")
                }
            };
            println!("{line}");
        }
        let modified = changes
            .iter()
            .any(|c| matches!(c, Change::Wrap { .. } | Change::Unwrap { .. }));
        if !modified {
            continue;
        }
        if !apply {
            println!("  (dry run: re-run with --apply to write; a backup is kept)");
            continue;
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let backup = cfg
            .path
            .with_extension(format!("json.sentinel-backup-{stamp}"));
        fs::copy(&cfg.path, &backup).map_err(|e| format!("backup failed, nothing written: {e}"))?;
        let mut out = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        out.push('\n');
        let tmp = cfg.path.with_extension("json.sentinel-tmp");
        fs::write(&tmp, out)
            .and_then(|()| fs::rename(&tmp, &cfg.path))
            .map_err(|e| e.to_string())?;
        println!("  written; backup at {}", backup.display());
        println!("  restart {} to pick up the change", cfg.client);
    }
    Ok(())
}

/// One static finding about a config.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanFinding {
    pub server: String,
    pub severity: &'static str,
    pub message: String,
}

pub fn scan_config(doc: &Value, cfg: &ClientConfig) -> Vec<ScanFinding> {
    let mut out = Vec::new();
    let Some(servers) = doc.get(cfg.key).and_then(Value::as_object) else {
        return out;
    };
    for (name, entry) in servers {
        let mut push = |severity, message: String| {
            out.push(ScanFinding {
                server: name.clone(),
                severity,
                message,
            });
        };
        if let Some(url) = entry.get("url").and_then(Value::as_str) {
            if url.starts_with("http://")
                && !url.contains("://localhost")
                && !url.contains("://127.0.0.1")
            {
                push(
                    "high",
                    "remote server over plain HTTP: traffic and tokens can be read in transit"
                        .into(),
                );
            }
            push(
                "info",
                "remote server: not inspected yet (remote MCP comes with the Phase 4 gateway; use the LLM proxy or SDK meanwhile)".into(),
            );
        }

        let (cmd, args) = if is_wrapped(entry) {
            let all = args_of(entry);
            let sep = all
                .iter()
                .position(|a| a == "--")
                .map(|i| i + 1)
                .unwrap_or(all.len());
            (
                all.get(sep).cloned().unwrap_or_default(),
                all.get(sep + 1..)
                    .map(<[String]>::to_vec)
                    .unwrap_or_default(),
            )
        } else {
            if entry.get("command").is_some() {
                push(
                    "medium",
                    "runs without SENTINEL (run `sentinel install`)".into(),
                );
            }
            (
                entry
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                args_of(entry),
            )
        };

        let stem = Path::new(&cmd)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match stem.as_str() {
            "npx" | "bunx" | "pnpx" => {
                if let Some(pkg) = args.iter().find(|a| !a.starts_with('-')) {
                    let unpinned = match pkg.strip_prefix('@') {
                        Some(scoped) => !scoped.contains('@'),
                        None => !pkg.contains('@'),
                    };
                    if unpinned || pkg.ends_with("@latest") {
                        push(
                            "medium",
                            format!(
                                "`{pkg}` is not pinned to a version: every launch may run new code"
                            ),
                        );
                    }
                }
            }
            "uvx" | "pipx" => {
                if let Some(pkg) = args.iter().find(|a| !a.starts_with('-') && *a != "run") {
                    if !pkg.contains("==") && !pkg.contains('@') {
                        push("medium", format!("`{pkg}` is not pinned to a version"));
                    }
                }
            }
            "docker" | "podman" => {
                if let Some(image) = args
                    .iter()
                    .skip_while(|a| *a != "run")
                    .skip(1)
                    .find(|a| !a.starts_with('-') && !a.contains('='))
                {
                    let last = image.rsplit('/').next().unwrap_or(image);
                    if !image.contains("@sha256:")
                        && (!last.contains(':') || last.ends_with(":latest"))
                    {
                        push(
                            "medium",
                            format!("image `{image}` is not pinned (use a version tag or digest)"),
                        );
                    }
                }
                if args.iter().any(|a| a == "--privileged") {
                    push("high", "container runs --privileged".into());
                }
            }
            _ => {}
        }

        if let Some(env) = entry.get("env").and_then(Value::as_object) {
            for (key, value) in env {
                let secretish_name = ["KEY", "TOKEN", "SECRET", "PASSWORD", "PAT"]
                    .iter()
                    .any(|k| key.to_ascii_uppercase().contains(k));
                let looks_secret =
                    sentinel_engine::args::inspect_call("env", &json!({ key: value }))
                        .iter()
                        .any(|f| f.rule == "ARG-SECRET");
                let is_reference = value
                    .as_str()
                    .is_some_and(|v| v.starts_with("${") || v.is_empty());
                if (looks_secret || secretish_name) && !is_reference {
                    push(
                        "high",
                        format!(
                            "plaintext secret in env `{key}`: anyone who can read this file has it"
                        ),
                    );
                }
            }
        }
    }
    out
}

pub fn scan(configs: &[ClientConfig]) -> Result<bool, String> {
    let mut any_high = false;
    if configs.is_empty() {
        println!("No MCP client configs found. Use --config <path> to name one.");
    }
    for cfg in configs {
        let text =
            fs::read_to_string(&cfg.path).map_err(|e| format!("{}: {e}", cfg.path.display()))?;
        let doc: Value = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(e) => {
                println!("{}: not plain JSON ({e}), skipped", cfg.path.display());
                continue;
            }
        };
        println!("{} ({})", cfg.path.display(), cfg.client);
        let findings = scan_config(&doc, cfg);
        if findings.is_empty() {
            println!("  no issues");
        }
        for f in findings {
            any_high |= f.severity == "high";
            println!("  [{}] {}: {}", f.severity, f.server, f.message);
        }
    }
    Ok(any_high)
}

/// Every MCP server in the given client configs: whether SENTINEL protects it, what it
/// launches, and the scan issues found for it. Used by the console's server inventory.
pub fn inventory(configs: &[ClientConfig]) -> Value {
    let mut clients = Vec::new();
    for cfg in configs {
        let doc: Option<Value> = fs::read_to_string(&cfg.path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let Some(doc) = doc else {
            clients.push(serde_json::json!({
                "client": cfg.client, "path": cfg.path.display().to_string(),
                "readable": false, "servers": [],
            }));
            continue;
        };
        let findings = scan_config(&doc, cfg);
        let mut servers = Vec::new();
        if let Some(map) = doc.get(cfg.key).and_then(Value::as_object) {
            for (name, entry) in map {
                let wrapped = is_wrapped(entry);
                let args = args_of(entry);
                let launch = if wrapped {
                    args.iter()
                        .skip_while(|a| *a != "--")
                        .skip(1)
                        .cloned()
                        .collect::<Vec<_>>()
                } else {
                    std::iter::once(
                        entry
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    )
                    .chain(args)
                    .collect()
                };
                let remote = entry.get("url").and_then(Value::as_str);
                servers.push(serde_json::json!({
                    "name": name,
                    "protected": wrapped,
                    "transport": if remote.is_some() { "http" } else { "stdio" },
                    "launch": remote.map(str::to_owned).unwrap_or_else(|| launch.join(" ")),
                    "issues": findings.iter().filter(|f| &f.server == name)
                        .map(|f| serde_json::json!({"severity": f.severity, "message": f.message}))
                        .collect::<Vec<_>>(),
                }));
            }
        }
        clients.push(serde_json::json!({
            "client": cfg.client, "path": cfg.path.display().to_string(),
            "readable": true, "servers": servers,
        }));
    }
    Value::Array(clients)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn cfg() -> ClientConfig {
        ClientConfig {
            client: "cursor",
            path: PathBuf::from("mcp.json"),
            key: "mcpServers",
        }
    }

    #[test]
    fn wrap_then_unwrap_round_trips_and_keeps_other_keys() {
        let original = json!({
            "theme": "dark",
            "mcpServers": {
                "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/tmp"], "env": {"A": "1"}},
                "remote": {"url": "https://mcp.example.com/mcp"}
            }
        });
        let mut doc = original.clone();
        let changes = transform(&mut doc, &cfg(), "/opt/sentinel", true);
        assert_eq!(
            changes[0],
            Change::Wrap {
                server: "fs".into()
            }
        );
        assert_eq!(
            changes[1],
            Change::Remote {
                server: "remote".into()
            }
        );
        assert_eq!(doc["mcpServers"]["fs"]["command"], "/opt/sentinel");
        assert_eq!(doc["mcpServers"]["fs"]["args"][0], "run");
        assert_eq!(doc["mcpServers"]["fs"]["env"], json!({"A": "1"}));
        assert_eq!(doc["theme"], "dark");

        // Idempotent.
        assert_eq!(
            transform(&mut doc, &cfg(), "/opt/sentinel", true),
            vec![
                Change::AlreadyWrapped {
                    server: "fs".into()
                },
                Change::Remote {
                    server: "remote".into()
                },
            ]
        );

        transform(&mut doc, &cfg(), "/opt/sentinel", false);
        assert_eq!(doc, original);
    }

    #[test]
    fn scan_finds_unpinned_and_secrets() {
        let doc = json!({"mcpServers": {
            "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"}},
            "pinned": {"command": "npx", "args": ["-y", "pkg@1.2.3"]},
            "img": {"command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/x/server"]},
            "web": {"url": "http://mcp.example.com/sse"}
        }});
        let f = scan_config(&doc, &cfg());
        let about = |s: &str| {
            f.iter()
                .filter(|x| x.server == s)
                .map(|x| x.message.clone())
                .collect::<Vec<_>>()
                .join(" | ")
        };
        assert!(about("gh").contains("not pinned"), "{f:?}");
        assert!(about("gh").contains("plaintext secret"));
        assert!(!about("pinned").contains("not pinned"));
        assert!(about("img").contains("image"));
        assert!(about("web").contains("plain HTTP"));
    }
}
