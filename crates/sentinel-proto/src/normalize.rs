//! JsonRpcMessage → AgentEvent.

use serde_json::{Map, Value};

use crate::event::{
    AgentEvent, ContentBlock, Direction, Operation, Provenance, RpcEnvelope, RpcKind, ServerRef,
    SessionRef, ToolDefinition, Trust,
};
use crate::jsonrpc::JsonRpcMessage;
use crate::SCHEMA_VERSION;

/// Everything the interceptor knows about a message besides its content.
#[derive(Debug, Clone)]
pub struct NormalizeContext<'a> {
    pub event_id: String,
    pub observed_at_ms: u64,
    pub session: SessionRef,
    pub server: ServerRef,
    pub direction: Direction,
    pub protocol_version: Option<String>,
    /// For responses and errors: the method of the request they answer, from the
    /// [`crate::Correlator`].
    pub correlated_method: Option<&'a str>,
    pub raw_len: usize,
}

/// Normalise one message. Never fails: unknown shapes become [`Operation::Other`].
pub fn normalize(msg: &JsonRpcMessage, ctx: NormalizeContext<'_>) -> AgentEvent {
    let (kind, method) = match msg {
        JsonRpcMessage::Request { method, .. } => (RpcKind::Request, Some(method.as_str())),
        JsonRpcMessage::Notification { method, .. } => {
            (RpcKind::Notification, Some(method.as_str()))
        }
        JsonRpcMessage::Response { .. } => (RpcKind::Response, ctx.correlated_method),
        JsonRpcMessage::Error { .. } => (RpcKind::Error, ctx.correlated_method),
    };

    let operation = classify(msg, method);
    let provenance = match ctx.direction {
        Direction::ServerToClient => Provenance {
            trust: Trust::Untrusted,
            source: Some(format!("server:{}", ctx.server.server_id)),
        },
        Direction::ClientToServer => Provenance {
            trust: Trust::Trusted,
            source: Some(match &ctx.session.client {
                Some(client) => format!("client:{client}"),
                None => "client".to_owned(),
            }),
        },
    };

    AgentEvent {
        schema_version: SCHEMA_VERSION,
        event_id: ctx.event_id,
        observed_at_ms: ctx.observed_at_ms,
        session: ctx.session,
        server: ctx.server,
        direction: ctx.direction,
        protocol_version: ctx.protocol_version,
        rpc: RpcEnvelope {
            kind,
            id: msg.id().cloned(),
            method: method.map(str::to_owned),
        },
        operation,
        provenance,
        raw_len: ctx.raw_len,
    }
}

fn classify(msg: &JsonRpcMessage, method: Option<&str>) -> Operation {
    match msg {
        JsonRpcMessage::Request { method, params, .. } => classify_request(method, params),
        JsonRpcMessage::Notification { method, .. } => Operation::Notification {
            method: method.clone(),
        },
        JsonRpcMessage::Response { result, .. } => classify_result(method, result),
        JsonRpcMessage::Error { error, .. } => Operation::RpcError {
            code: error.code,
            message: error.message.clone(),
        },
    }
}

fn classify_request(method: &str, params: &Option<Value>) -> Operation {
    let params = params.clone().unwrap_or_else(|| Value::Object(Map::new()));
    let str_field = |key: &str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let object_field = |key: &str| {
        params
            .get(key)
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()))
    };
    match method {
        "initialize" => Operation::Initialize { params },
        "tools/list" => Operation::ListTools,
        "tools/call" => Operation::CallTool {
            name: str_field("name"),
            arguments: object_field("arguments"),
        },
        "resources/read" => Operation::ReadResource {
            uri: str_field("uri"),
        },
        "prompts/get" => Operation::GetPrompt {
            name: str_field("name"),
            arguments: object_field("arguments"),
        },
        "sampling/createMessage" => Operation::Sampling { params },
        "elicitation/create" => Operation::Elicitation { params },
        other => Operation::Other {
            method: Some(other.to_owned()),
        },
    }
}

fn classify_result(method: Option<&str>, result: &Value) -> Operation {
    let blocks = |key: &str, default_kind: &str| -> Vec<ContentBlock> {
        result
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|v| ContentBlock::from_value_lenient(v, default_kind))
                    .collect()
            })
            .unwrap_or_default()
    };
    match method {
        Some("tools/list") => Operation::ToolsListed {
            tools: result
                .get("tools")
                .and_then(Value::as_array)
                .map(|tools| {
                    tools
                        .iter()
                        .map(ToolDefinition::from_value_lenient)
                        .collect()
                })
                .unwrap_or_default(),
            next_cursor: result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned),
        },
        Some("tools/call") => Operation::ToolResult {
            content: blocks("content", "text"),
            structured_content: result.get("structuredContent").cloned(),
            is_error: result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        },
        Some("resources/read") => Operation::ResourceContents {
            contents: blocks("contents", "resource_contents"),
        },
        Some("prompts/get") => Operation::PromptMessages {
            messages: result.get("messages").cloned().unwrap_or(Value::Null),
        },
        other => Operation::Other {
            method: other.map(str::to_owned),
        },
    }
}
