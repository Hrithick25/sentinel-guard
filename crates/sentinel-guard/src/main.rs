//! `sentinel` — SENTINEL Guard command line.

mod install;
mod llm;
mod ml;
mod mock;
mod paths;
mod policy_file;
mod proxy;
mod replay;
mod sandbox;
mod sessions;
mod shared;
mod state;
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sentinel_ledger::{load_or_create_key, Ledger};

use crate::state::{pin_id, Approved, FileStore};

#[derive(Parser)]
#[command(
    name = "sentinel",
    version,
    about = "Runtime security for AI agents and MCP servers"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run an MCP stdio server behind the SENTINEL proxy: `sentinel run --name fs -- npx -y server-fs`.
    Run {
        /// Name of the server, as configured in the MCP client.
        #[arg(long)]
        name: String,
        /// Which MCP client launched this (for the audit log).
        #[arg(long)]
        client: Option<String>,
        /// Run the server in a sandbox: no network, no files outside the allow-lists
        /// (Windows: AppContainer + Job Object; Linux: bubblewrap; macOS: sandbox-exec).
        #[arg(long)]
        sandbox: bool,
        /// With --sandbox: a file or directory the server may read (repeatable).
        #[arg(long, requires = "sandbox")]
        allow_read: Vec<PathBuf>,
        /// With --sandbox: a file or directory the server may read and write (repeatable).
        #[arg(long, requires = "sandbox")]
        allow_write: Vec<PathBuf>,
        /// With --sandbox: allow internet access (on Linux/macOS: all networks).
        #[arg(long, requires = "sandbox")]
        allow_net: bool,
        /// With --sandbox: allow private networks (LAN, home, office). Windows only;
        /// on Linux/macOS it is the same as --allow-net.
        #[arg(long, requires = "sandbox")]
        allow_lan: bool,
        /// The server command and its arguments.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Put every stdio MCP server of your MCP clients behind SENTINEL (dry run unless --apply).
    Install(ConfigArgs),
    /// Undo `install` (dry run unless --apply).
    Uninstall(ConfigArgs),
    /// Audit MCP client configs: unprotected servers, unpinned packages, plaintext secrets.
    /// Exits 1 when a high-severity issue is found.
    Scan {
        /// Scan this config file instead of the discovered ones.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// List calls and tool changes waiting for approval.
    Pending,
    /// Approve a held call or a changed tool definition by its id.
    Approve { id: String },
    /// Quarantine a server by name: a running proxy kills it, and it will not start again.
    Quarantine {
        name: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a quarantine.
    Release { name: String },
    /// Proxy the Anthropic / OpenAI APIs (127.0.0.1 only) and check model tool calls.
    LlmProxy {
        /// Port to listen on (0 = any free port).
        #[arg(long, default_value_t = llm::DEFAULT_PORT)]
        port: u16,
        /// Upstream for /v1/messages.
        #[arg(long, default_value = "https://api.anthropic.com")]
        anthropic_upstream: String,
        /// Upstream for /v1/chat/completions.
        #[arg(long, default_value = "https://api.openai.com")]
        openai_upstream: String,
    },
    /// Open the local web console and API (127.0.0.1 only): approvals, activity, servers, policy.
    Ui {
        /// Port to listen on (0 = any free port). SDK clients read it from `api.json`.
        #[arg(long, default_value_t = ui::DEFAULT_PORT)]
        port: u16,
    },
    /// Show recent audit-log records.
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Verify the audit log's hash chain.
    Verify,
    /// Show or change the policy (preset, enforce/shadow mode, allowed hosts).
    Policy {
        /// developer (default), strict or enterprise.
        #[arg(long)]
        preset: Option<String>,
        /// enforce, or shadow (decide and log, but block nothing).
        #[arg(long)]
        mode: Option<String>,
        /// Add a host that may always be called (exact, or `*.example.com`). Repeatable.
        #[arg(long = "allow-host")]
        allow_host: Vec<String>,
        /// Remove a host from the allow list. Repeatable.
        #[arg(long = "remove-host")]
        remove_host: Vec<String>,
    },
    /// Run evaluation-corpus cases (JSONL files or directories) through the engine and print verdicts.
    Replay {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Policy preset to evaluate (default: developer).
        #[arg(long, default_value = "developer")]
        preset: String,
        /// enforce or shadow.
        #[arg(long, default_value = "enforce")]
        mode: String,
        /// Also run the (experimental) injection classifier.
        #[arg(long)]
        ml: bool,
        /// One engine per server with shared taint history, as `sentinel run` deploys them.
        #[arg(long)]
        per_server: bool,
    },
    #[command(name = "__mock-server", hide = true)]
    MockServer,
}

#[derive(clap::Args)]
struct ConfigArgs {
    /// Change this config file instead of the discovered ones.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Client the --config file belongs to (claude-desktop, claude-code, cursor, vscode, windsurf).
    #[arg(long, requires = "config")]
    client: Option<String>,
    /// Write the changes (a backup of each file is kept).
    #[arg(long)]
    apply: bool,
}

fn configs(path: Option<PathBuf>, client: Option<String>) -> Vec<install::ClientConfig> {
    match path {
        Some(p) => vec![install::explicit(p, client)],
        None => install::discover(),
    }
}

/// Changing what SENTINEL enforces needs a person at a terminal. Agents run commands
/// through pipes, so this stops the easy case of an agent approving its own call. It is
/// not a boundary against a program that already has free use of this user account.
fn confirm(action: &str) -> Result<(), String> {
    use std::io::{stderr, stdin, IsTerminal};
    if !stdin().is_terminal() || !stderr().is_terminal() {
        return Err(format!(
            "to {action}, run this yourself in a terminal or use the console (`sentinel ui`)"
        ));
    }
    eprint!("About to {action}. Type yes to continue: ");
    let mut answer = String::new();
    stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err("cancelled".into())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run {
            name,
            client,
            sandbox,
            allow_read,
            allow_write,
            allow_net,
            allow_lan,
            command,
        } => proxy::run(proxy::RunOptions {
            name,
            client,
            command,
            sandbox: sandbox.then_some(sandbox::Spec {
                allow_read,
                allow_write,
                allow_net,
                allow_lan,
            }),
        }),
        Command::Quarantine { name, reason } => quarantine(
            &name,
            Some(reason.unwrap_or_else(|| "quarantined by the user".into())),
        ),
        Command::Release { name } => confirm(&format!("release `{name}` from quarantine"))
            .and_then(|()| quarantine(&name, None)),
        Command::Install(a) => install::install(&configs(a.config, a.client), a.apply, true)
            .map(|()| ExitCode::SUCCESS),
        Command::Uninstall(a) => if a.apply {
            confirm("remove SENTINEL from your MCP clients")
        } else {
            Ok(())
        }
        .and_then(|()| install::install(&configs(a.config, a.client), a.apply, false))
        .map(|()| ExitCode::SUCCESS),
        Command::Scan { config } => install::scan(&configs(config, None)).map(|high| {
            if high {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }),
        Command::Pending => pending().map(|()| ExitCode::SUCCESS),
        Command::Approve { id } => confirm(&format!("approve {id}")).and_then(|()| approve(&id)),
        Command::LlmProxy {
            port,
            anthropic_upstream,
            openai_upstream,
        } => llm::run(llm::Config {
            port,
            anthropic_upstream,
            openai_upstream,
        })
        .map(|()| ExitCode::SUCCESS),
        Command::Ui { port } => ui::run(port).map(|()| ExitCode::SUCCESS),
        Command::Log { limit } => log(limit).map(|()| ExitCode::SUCCESS),
        Command::Verify => verify(),
        Command::Policy {
            preset,
            mode,
            allow_host,
            remove_host,
        } => policy_cmd(preset, mode, allow_host, remove_host).map(|()| ExitCode::SUCCESS),
        Command::Replay {
            inputs,
            preset,
            mode,
            ml,
            per_server,
        } => parse_enum(&preset)
            .and_then(|preset| Ok((preset, parse_enum(&mode)?)))
            .and_then(|(preset, mode)| {
                replay::run(
                    &inputs,
                    &sentinel_engine::Policy {
                        preset,
                        mode,
                        ..Default::default()
                    },
                    ml,
                    per_server,
                )
            })
            .map(|()| ExitCode::SUCCESS),
        Command::MockServer => Ok(mock::run()),
    };
    result.unwrap_or_else(|e| {
        eprintln!("sentinel: {e}");
        ExitCode::FAILURE
    })
}

fn pending() -> Result<(), String> {
    let state = FileStore::new(paths::state_file()).load()?;
    if state.pending_calls.is_empty() && state.pending_pins.values().all(|t| t.is_empty()) {
        println!("Nothing is waiting for approval.");
        return Ok(());
    }
    for call in &state.pending_calls {
        println!(
            "call   {}  {} on {}",
            call.approval_id, call.tool, call.server_id
        );
        for reason in &call.reasons {
            println!("         - {reason}");
        }
    }
    for (server, tools) in &state.pending_pins {
        for (tool, pin) in tools {
            println!(
                "change {}  {tool} on {server} changed its definition",
                pin_id(pin)
            );
            if let Some(desc) = pin.definition.get("description").and_then(|d| d.as_str()) {
                println!("         new description: {desc}");
            }
        }
    }
    Ok(())
}

fn approve(id: &str) -> Result<ExitCode, String> {
    let store = FileStore::new(paths::state_file());
    match store.approve(id).map_err(|e| e.to_string())? {
        Some(Approved::Call { tool }) => {
            println!("Approved one matching retry of `{tool}`.");
            Ok(ExitCode::SUCCESS)
        }
        Some(Approved::Pin { server_id, tool }) => {
            println!(
                "Accepted the new definition of `{tool}` on {server_id}; it reappears after the client reloads tools."
            );
            Ok(ExitCode::SUCCESS)
        }
        None => {
            eprintln!("sentinel: no pending call or change with id {id} (see `sentinel pending`)");
            Ok(ExitCode::FAILURE)
        }
    }
}

fn ledger() -> Result<Ledger, String> {
    let key = load_or_create_key(&paths::key_file()).map_err(|e| e.to_string())?;
    Ledger::open(paths::ledger_file(), key).map_err(|e| e.to_string())
}

fn log(limit: usize) -> Result<(), String> {
    let records = ledger()?.records().map_err(|e| e.to_string())?;
    for r in records.iter().skip(records.len().saturating_sub(limit)) {
        println!("{}", serde_json::to_string(r).map_err(|e| e.to_string())?);
    }
    Ok(())
}

fn verify() -> Result<ExitCode, String> {
    let report = ledger()?.verify().map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Parse a snake_case enum value (preset or mode) the way the policy file spells it.
fn parse_enum<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(value.to_ascii_lowercase()))
        .map_err(|_| format!("unknown value `{value}`"))
}

fn policy_cmd(
    preset: Option<String>,
    mode: Option<String>,
    allow_host: Vec<String>,
    remove_host: Vec<String>,
) -> Result<(), String> {
    let mut policy = policy_file::load();
    let changed =
        preset.is_some() || mode.is_some() || !allow_host.is_empty() || !remove_host.is_empty();
    if let Some(p) = preset {
        policy.preset = parse_enum(&p)?;
    }
    if let Some(m) = mode {
        policy.mode = parse_enum(&m)?;
    }
    for h in allow_host {
        if !policy.allow_hosts.contains(&h) {
            policy.allow_hosts.push(h);
        }
    }
    policy.allow_hosts.retain(|h| !remove_host.contains(h));
    if changed {
        confirm("change the policy")?;
        policy_file::save(&policy)?;
        println!("Saved. Running proxies pick up the change when their MCP client restarts them.");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&policy).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn quarantine(name: &str, reason: Option<String>) -> Result<ExitCode, String> {
    let store = state::FileStore::new(paths::state_file());
    let on = reason.is_some();
    let changed = store
        .update(|s| match reason {
            Some(r) => s.quarantined.insert(name.to_owned(), r).is_none(),
            None => s.quarantined.remove(name).is_some(),
        })
        .map_err(|e| e.to_string())?;
    match (on, changed) {
        (true, true) => println!(
            "{name} is quarantined: running sessions stop within seconds; it will not start again."
        ),
        (true, false) => println!("{name} was already quarantined."),
        (false, true) => println!("{name} is released."),
        (false, false) => println!("{name} was not quarantined."),
    }
    Ok(ExitCode::SUCCESS)
}
