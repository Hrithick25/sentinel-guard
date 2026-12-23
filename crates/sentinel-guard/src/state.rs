//! File-backed pins and approvals, shared by every proxy process of this user.
//!
//! One small JSON file, read fresh on every query and rewritten under an exclusive lock
//! on a sibling `.lock` file. Queries are rare (tool lists, held calls), so simplicity
//! wins over caching. Writes go to a temp file that is renamed into place, so readers
//! never see half a document.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use sentinel_engine::{PendingCall, Pin, Store};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    /// server_id → tool → accepted definition
    #[serde(default)]
    pub pins: BTreeMap<String, BTreeMap<String, Pin>>,
    /// server_id → tool → changed definition waiting for approval
    #[serde(default)]
    pub pending_pins: BTreeMap<String, BTreeMap<String, Pin>>,
    /// Approval id → when it lapses (Unix ms). Replaces `approved_calls`, whose entries
    /// had no expiry; old files still load and those entries are dropped.
    #[serde(default)]
    pub grants: BTreeMap<String, u64>,
    #[serde(default)]
    pub pending_calls: Vec<PendingCall>,
    /// Server name → reason. A quarantined server is killed and not started again.
    #[serde(default)]
    pub quarantined: BTreeMap<String, String>,
}

/// How long an approved call may be retried.
const GRANT_TTL_MS: u64 = 15 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(u64::MAX) // a broken clock must not extend a grant
}

pub struct FileStore {
    path: PathBuf,
}

/// What `approve` did.
#[derive(Debug, PartialEq)]
pub enum Approved {
    Call { tool: String },
    Pin { server_id: String, tool: String },
}

impl FileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self) -> Result<State, String> {
        read_state(&self.path)
    }

    /// Read-modify-write under the lock. Refuses to overwrite an unreadable file.
    pub fn update<T>(&self, f: impl FnOnce(&mut State) -> T) -> std::io::Result<T> {
        if let Some(dir) = self.path.parent() {
            crate::paths::create_private_dir(dir)?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path.with_extension("lock"))?;
        lock.lock()?;
        let result = (|| {
            let mut state = read_state(&self.path).map_err(|e| {
                std::io::Error::other(format!("refusing to overwrite unreadable state {e}"))
            })?;
            let out = f(&mut state);
            let tmp = self.path.with_extension("json.tmp");
            let text = serde_json::to_string_pretty(&state).map_err(std::io::Error::other)?;
            crate::paths::write_private(&tmp, text.as_bytes())?;
            fs::rename(&tmp, &self.path)?;
            Ok(out)
        })();
        let _ = lock.unlock();
        result
    }

    /// Approve a held call or a changed tool definition by its id.
    pub fn approve(&self, id: &str) -> std::io::Result<Option<Approved>> {
        self.update(|s| {
            if let Some(pos) = s.pending_calls.iter().position(|c| c.approval_id == id) {
                let call = s.pending_calls.remove(pos);
                let now = now_ms();
                s.grants.retain(|_, until| *until > now);
                s.grants
                    .insert(call.approval_id, now.saturating_add(GRANT_TTL_MS));
                return Some(Approved::Call { tool: call.tool });
            }
            let (server_id, tool) = s.pending_pins.iter().find_map(|(server, tools)| {
                tools
                    .iter()
                    .find(|(_, pin)| pin_id(pin) == id)
                    .map(|(tool, _)| (server.clone(), tool.clone()))
            })?;
            let pin = s.pending_pins.get_mut(&server_id)?.remove(&tool)?;
            s.pins
                .entry(server_id.clone())
                .or_default()
                .insert(tool.clone(), pin);
            Some(Approved::Pin { server_id, tool })
        })
    }
}

/// Short id shown to the user for a pending definition change.
pub fn pin_id(pin: &Pin) -> String {
    pin.hash.chars().take(16).collect()
}

/// A state file that exists but cannot be parsed is an error, never "no pins": treating
/// it as empty would silently re-trust every tool and hide a rug pull.
fn read_state(path: &Path) -> Result<State, String> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

impl Store for FileStore {
    fn pin(&self, server_id: &str, tool: &str) -> Option<Pin> {
        match self.load() {
            Ok(state) => state.pins.get(server_id)?.get(tool).cloned(),
            Err(e) => {
                eprintln!("[sentinel] {e}; holding every tool until the state file is repaired");
                Some(Pin {
                    hash: "unreadable-state".into(),
                    definition: serde_json::Value::Null,
                })
            }
        }
    }

    fn pending_pin(&self, server_id: &str, tool: &str) -> Option<Pin> {
        self.load()
            .ok()?
            .pending_pins
            .get(server_id)?
            .get(tool)
            .cloned()
    }

    fn set_pin(&mut self, server_id: &str, tool: &str, pin: Pin) {
        let res = self.update(|s| {
            // Another proxy process may have pinned it first; the first pin wins.
            s.pins
                .entry(server_id.to_owned())
                .or_default()
                .entry(tool.to_owned())
                .or_insert(pin);
        });
        if let Err(e) = res {
            eprintln!("[sentinel] could not save pin for {tool}: {e}");
        }
    }

    fn set_pending_pin(&mut self, server_id: &str, tool: &str, pin: Pin) {
        let res = self.update(|s| {
            s.pending_pins
                .entry(server_id.to_owned())
                .or_default()
                .insert(tool.to_owned(), pin);
        });
        if let Err(e) = res {
            eprintln!("[sentinel] could not record pending change for {tool}: {e}");
        }
    }

    fn take_call_approval(&mut self, approval_id: &str) -> bool {
        if !self
            .load()
            .is_ok_and(|s| s.grants.contains_key(approval_id))
        {
            return false;
        }
        // Authorization depends on the commit, never on an earlier unlocked read.
        self.update(|s| {
            s.grants
                .remove(approval_id)
                .is_some_and(|until| until > now_ms())
        })
        .unwrap_or(false)
    }

    fn set_pending_call(&mut self, call: PendingCall) {
        let res = self.update(|s| {
            if !s
                .pending_calls
                .iter()
                .any(|c| c.approval_id == call.approval_id)
            {
                s.pending_calls.push(call);
            }
        });
        if let Err(e) = res {
            eprintln!("[sentinel] could not record held call: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn one_grant_survives_only_one_concurrent_retry() {
        let path = std::env::temp_dir().join(format!(
            "sentinel-approval-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        FileStore::new(&path)
            .update(|s| s.grants.insert("one".into(), now_ms() + 60_000))
            .expect("prepare");
        let barrier = Arc::new(Barrier::new(6));
        let workers: Vec<_> = (0..6)
            .map(|_| {
                let b = barrier.clone();
                let mut store = FileStore::new(&path);
                std::thread::spawn(move || {
                    b.wait();
                    store.take_call_approval("one")
                })
            })
            .collect();
        let grants = workers
            .into_iter()
            .map(|w| w.join().expect("worker"))
            .filter(|granted| *granted)
            .count();
        assert_eq!(grants, 1);
        assert!(!FileStore::new(&path).take_call_approval("one"));
        FileStore::new(&path)
            .update(|s| s.grants.insert("late".into(), now_ms() - 1))
            .expect("prepare");
        assert!(!FileStore::new(&path).take_call_approval("late"), "expired");
        fs::write(&path, r#"{"approved_calls":["old"]}"#).expect("old file");
        assert!(!FileStore::new(&path).take_call_approval("old"));
        let _ = fs::remove_file(path.with_extension("lock"));
        let _ = fs::remove_file(path);
    }
}
