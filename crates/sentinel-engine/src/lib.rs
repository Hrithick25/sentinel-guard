//! # sentinel-engine
//!
//! Deterministic (T0) detection and decisions for MCP traffic. One [`Engine`] per agent
//! session takes [`sentinel_proto::AgentEvent`]s and returns a [`Verdict`]:
//!
//! | Traffic | Checks |
//! |---|---|
//! | `tools/list` result | description/schema poisoning ([`text`]), cross-server shadowing ([`shadow`]), pin changes (rug pulls) |
//! | `tools/call` request | secrets, SSRF targets, secret paths, traversal, dangerous shell ([`args`]); calls to quarantined tools |
//! | tool results, resources, prompts, sampling | indirect prompt injection ([`text`]); marks the session tainted |
//!
//! ML classifiers (T1) and taint-based policy arrive in Phase 2 and plug in behind the
//! same `Verdict`.

pub mod args;
pub mod canonical;
pub mod capability;
pub mod engine;
pub mod policy;
pub mod shadow;
pub mod store;
pub mod taint;
pub mod text;
pub mod trajectory;
pub mod verdict;

pub use capability::Capabilities;
pub use engine::{approval_id, normalize_definition, Engine, TextClassifier, Thresholds};
pub use policy::{Mode, Override, Policy, Preset};
pub use store::{MemoryStore, PendingCall, Pin, Store};
pub use taint::{Taint, TaintDelta, TaintSignal};
pub use trajectory::Trajectory;
pub use verdict::{Decision, Finding, Severity, Surface, Verdict};
