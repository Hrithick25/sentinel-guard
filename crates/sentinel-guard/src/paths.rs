//! Where SENTINEL keeps its state (pins, approvals, audit ledger, key).

use std::env;
use std::path::PathBuf;

/// `$SENTINEL_HOME`, else the platform's per-user data directory.
pub fn data_dir() -> PathBuf {
    if let Some(home) = env::var_os("SENTINEL_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    if cfg!(windows) {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("Sentinel");
        }
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        return home.join("Library/Application Support/Sentinel");
    }
    env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"))
        .join("sentinel")
}

pub fn state_file() -> PathBuf {
    data_dir().join("state.json")
}

pub fn ledger_file() -> PathBuf {
    data_dir().join("audit.jsonl")
}

pub fn key_file() -> PathBuf {
    data_dir().join("ledger.key")
}
