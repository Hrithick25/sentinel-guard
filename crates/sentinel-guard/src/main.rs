//! `sentinel` — SENTINEL Guard command line.

mod install;
mod ml;
mod mock;
mod paths;
mod policy_file;
mod proxy;
mod replay;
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
    /// Open a local web page (127.0.0.1 only) to review and approve what is waiting.
    Ui {
        /// Port to listen on (default: any free port).
        #[arg(long, default_value_t = 0)]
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run {
            name,
            client,
            command,
        } => proxy::run(proxy::RunOptions {
            name,
            client,
            command,
        }),
        Command::Install(a) => install::install(&configs(a.config, a.client), a.apply, true)
            .map(|()| ExitCode::SUCCESS),
        Command::Uninstall(a) => install::install(&configs(a.config, a.client), a.apply, false)
            .map(|()| ExitCode::SUCCESS),
        Command::Scan { config } => install::scan(&configs(config, None)).map(|high| {
            if high {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }),
        Command::Pending => pending().map(|()| ExitCode::SUCCESS),
        Command::Approve { id } => approve(&id),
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
            println!("Approved this exact call to `{tool}`; ask the agent to retry it.");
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
        policy_file::save(&policy)?;
        println!("Saved. Running proxies pick up the change when their MCP client restarts them.");
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&policy).map_err(|e| e.to_string())?
    );
    Ok(())
}
