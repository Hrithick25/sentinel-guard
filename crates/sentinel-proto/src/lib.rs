//! # sentinel-proto
//!
//! The wire layer of SENTINEL Guard. It turns raw MCP traffic (JSON-RPC 2.0 over stdio or
//! Streamable HTTP) into one typed, transport-independent [`AgentEvent`] that every later
//! pipeline stage (enrich → detect → decide → enforce → record) consumes.
//!
//! ```text
//!   bytes ──JsonRpcMessage::parse──► JsonRpcMessage ──normalize(ctx)──► AgentEvent
//!                                         │                     ▲
//!                                         └──── Correlator ─────┘  (response → request method)
//! ```
//!
//! Design rules:
//! * **Never trust size or shape.** Parsing enforces a byte limit; tool definitions and
//!   content blocks are extracted leniently so a malformed or hostile message is still
//!   *represented* (and therefore inspected) instead of being dropped.
//! * **Responses carry no method.** The [`Correlator`] remembers which method each request
//!   id belonged to, with a hard cap so a flood of unanswered requests cannot exhaust memory.
//! * **Provenance is recorded, not judged.** Content travelling server → client is tagged
//!   [`Trust::Untrusted`]; deciding what that means is the policy layer's job.

pub mod correlate;
pub mod event;
pub mod jsonrpc;
pub mod normalize;

pub use correlate::Correlator;
pub use event::{
    AgentEvent, ContentBlock, Direction, LaunchSpec, Operation, Provenance, RpcEnvelope, RpcKind,
    ServerRef, SessionRef, ToolDefinition, Transport, Trust,
};
pub use jsonrpc::{JsonRpcMessage, ProtoError, RequestId, RpcError};
pub use normalize::{normalize, NormalizeContext};

/// Version of the [`AgentEvent`] schema. Bump on any breaking change to its JSON shape.
pub const SCHEMA_VERSION: u16 = 1;

/// Default upper bound for a single JSON-RPC message (4 MiB).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
