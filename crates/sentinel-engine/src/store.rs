//! State the engine needs across messages: tool pins and human approvals.
//!
//! The engine only sees this trait. The proxy plugs in a file-backed store shared by all
//! proxy processes; tests and replay use [`MemoryStore`].

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A tool definition the user has accepted (trust on first use, or explicit approval).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pin {
    /// SHA-256 of the canonical JSON of the definition.
    pub hash: String,
    pub definition: Value,
}

/// A tool call waiting for approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendingCall {
    pub approval_id: String,
    pub server_id: String,
    pub tool: String,
    pub reasons: Vec<String>,
}

pub trait Store {
    fn pin(&self, server_id: &str, tool: &str) -> Option<Pin>;
    fn set_pin(&mut self, server_id: &str, tool: &str, pin: Pin);
    /// A changed definition that is waiting for `sentinel approve`.
    fn set_pending_pin(&mut self, _server_id: &str, _tool: &str, _pin: Pin) {}
    /// A changed definition waiting for approval, if any.
    fn pending_pin(&self, _server_id: &str, _tool: &str) -> Option<Pin> {
        None
    }
    /// Atomically consume a grant. A failed write must return false.
    fn take_call_approval(&mut self, _approval_id: &str) -> bool {
        false
    }
    fn set_pending_call(&mut self, _call: PendingCall) {}
}

/// In-memory store for tests and corpus replay.
#[derive(Debug, Default)]
pub struct MemoryStore {
    pub pins: HashMap<(String, String), Pin>,
    pub pending_pins: HashMap<(String, String), Pin>,
    pub approved_calls: HashSet<String>,
    pub pending_calls: Vec<PendingCall>,
}

impl Store for MemoryStore {
    fn pin(&self, server_id: &str, tool: &str) -> Option<Pin> {
        self.pins
            .get(&(server_id.to_owned(), tool.to_owned()))
            .cloned()
    }

    fn set_pin(&mut self, server_id: &str, tool: &str, pin: Pin) {
        self.pins
            .insert((server_id.to_owned(), tool.to_owned()), pin);
    }

    fn set_pending_pin(&mut self, server_id: &str, tool: &str, pin: Pin) {
        self.pending_pins
            .insert((server_id.to_owned(), tool.to_owned()), pin);
    }

    fn pending_pin(&self, server_id: &str, tool: &str) -> Option<Pin> {
        self.pending_pins
            .get(&(server_id.to_owned(), tool.to_owned()))
            .cloned()
    }

    fn take_call_approval(&mut self, approval_id: &str) -> bool {
        self.approved_calls.remove(approval_id)
    }

    fn set_pending_call(&mut self, call: PendingCall) {
        if !self
            .pending_calls
            .iter()
            .any(|c| c.approval_id == call.approval_id)
        {
            self.pending_calls.push(call);
        }
    }
}
