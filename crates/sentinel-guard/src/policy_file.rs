//! `$SENTINEL_HOME/policy.json`: the policy every proxy process loads at start.

use std::fs;

use sentinel_engine::{Policy, Preset};

use crate::paths;

/// The configured policy. A missing file means the default (developer, enforce). An
/// unreadable one means **strict**: fail closed, and say so on stderr.
pub fn load() -> Policy {
    let path = paths::data_dir().join("policy.json");
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!(
                "[sentinel] {} is invalid ({e}); using the strict preset until it is fixed",
                path.display()
            );
            Policy::preset(Preset::Strict)
        }),
        Err(_) => Policy::default(),
    }
}

pub fn save(policy: &Policy) -> Result<(), String> {
    let dir = paths::data_dir();
    paths::create_private_dir(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("policy.json");
    let tmp = dir.join("policy.json.tmp");
    let text = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())? + "\n";
    paths::write_private(&tmp, text.as_bytes())
        .and_then(|()| fs::rename(&tmp, &path))
        .map_err(|e| format!("{}: {e}", path.display()))
}
