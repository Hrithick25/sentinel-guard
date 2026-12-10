//! The canonical event every SENTINEL pipeline stage works on.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::jsonrpc::RequestId;

/// One MCP message, normalised. Serialised form is described by
/// `schemas/agent_event.schema.json` (generated; see `tests/schema.rs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgentEvent {
    /// [`crate::SCHEMA_VERSION`] at the time the event was produced.
    pub schema_version: u16,
    /// Unique id assigned by the interceptor.
    pub event_id: String,
    /// Wall-clock time the interceptor saw the message, in Unix milliseconds.
    pub observed_at_ms: u64,
    pub session: SessionRef,
    pub server: ServerRef,
    pub direction: Direction,
    /// MCP protocol version negotiated for (or, since 2026-07-28, carried by) this message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    pub rpc: RpcEnvelope,
    pub operation: Operation,
    pub provenance: Provenance,
    /// Size of the raw message in bytes.
    pub raw_len: usize,
}

/// The agent session the message belongs to. Taint state is tracked per session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRef {
    pub session_id: String,
    /// MCP client name, e.g. "claude-desktop", "cursor".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

/// The MCP server on the other end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerRef {
    /// Stable id: hash of the launch spec (stdio) or the origin URL (HTTP).
    pub server_id: String,
    /// Name the user gave the server in the client config.
    pub name: String,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<LaunchSpec>,
}

/// How a stdio server was started. Supply-chain checks key off this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LaunchSpec {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub fn opposite(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Stdio,
    StreamableHttp,
    /// Legacy HTTP+SSE transport (pre 2025-03-26).
    Sse,
}

/// JSON-RPC framing facts, kept for audit and correlation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcEnvelope {
    pub kind: RpcKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RequestId>,
    /// For requests and notifications, the method. For responses, the method of the request
    /// they answer, when the correlator knew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RpcKind {
    Request,
    Notification,
    Response,
    Error,
}

/// What the message *does*, independent of framing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Operation {
    Initialize {
        params: Value,
    },
    ListTools,
    /// A `tools/list` result: the moment poisoning and rug pulls become visible.
    ToolsListed {
        tools: Vec<ToolDefinition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    CallTool {
        name: String,
        arguments: Value,
    },
    /// A `tools/call` result: the main carrier of indirect prompt injection.
    ToolResult {
        content: Vec<ContentBlock>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        structured_content: Option<Value>,
        is_error: bool,
    },
    ReadResource {
        uri: String,
    },
    ResourceContents {
        contents: Vec<ContentBlock>,
    },
    GetPrompt {
        name: String,
        arguments: Value,
    },
    PromptMessages {
        messages: Value,
    },
    /// Server asks the client's model to generate text (`sampling/createMessage`).
    Sampling {
        params: Value,
    },
    /// Server asks the user for input (`elicitation/create`).
    Elicitation {
        params: Value,
    },
    Notification {
        method: String,
    },
    RpcError {
        code: i64,
        message: String,
    },
    Other {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
    },
}

/// A tool as advertised by a server. Extracted leniently: a malformed entry is still
/// represented so it gets inspected rather than silently passed through.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "empty_object")]
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

impl ToolDefinition {
    /// Build from an untrusted JSON value without ever failing.
    pub fn from_value_lenient(value: &Value) -> Self {
        let get_str = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
        Self {
            name: get_str("name").unwrap_or_default(),
            title: get_str("title"),
            description: get_str("description"),
            input_schema: value
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(empty_object),
            output_schema: value.get("outputSchema").cloned(),
            annotations: value.get("annotations").cloned(),
        }
    }
}

/// One piece of content (text, image, embedded resource, resource link, …).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ContentBlock {
    /// MCP content type ("text", "image", "audio", "resource", "resource_link"), or
    /// "resource_contents" for items of a `resources/read` result.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Length of base64 `data` / `blob` payloads. The payload itself is not copied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_len: Option<usize>,
}

impl ContentBlock {
    /// Build from an untrusted JSON value without ever failing. Text inside embedded
    /// resources is lifted to `text` so detectors see it.
    pub fn from_value_lenient(value: &Value, default_kind: &str) -> Self {
        let inner = value.get("resource").filter(|v| v.is_object());
        let pick = |key: &str| {
            value
                .get(key)
                .or_else(|| inner.and_then(|r| r.get(key)))
                .and_then(Value::as_str)
        };
        let binary_len = pick("data").or_else(|| pick("blob")).map(str::len);
        Self {
            kind: value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or(default_kind)
                .to_owned(),
            text: pick("text").map(str::to_owned),
            uri: pick("uri").map(str::to_owned),
            mime_type: pick("mimeType").map(str::to_owned),
            binary_len,
        }
    }
}

/// Where the content came from. Server → client content starts out untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Provenance {
    pub trust: Trust,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
    Unknown,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}
