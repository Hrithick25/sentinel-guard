//! JSON-RPC 2.0 framing as used by MCP.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// A JSON-RPC request id. MCP allows strings and integers (never null for requests).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RequestId {
    Number(i64),
    String(String),
}

/// The `error` member of a JSON-RPC error response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("message is {len} bytes, limit is {max}")]
    Oversized { len: usize, max: usize },
    #[error("invalid JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("not a JSON-RPC 2.0 message: {0}")]
    NotJsonRpc(&'static str),
    #[error("JSON-RPC batches are not part of MCP since protocol version 2025-06-18")]
    BatchUnsupported,
}

/// One JSON-RPC 2.0 message.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcMessage {
    Request {
        id: RequestId,
        method: String,
        params: Option<Value>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
    Response {
        id: RequestId,
        result: Value,
    },
    Error {
        id: Option<RequestId>,
        error: RpcError,
    },
}

impl JsonRpcMessage {
    /// Parse one message from raw bytes, refusing anything larger than `max_len`.
    pub fn parse(bytes: &[u8], max_len: usize) -> Result<Self, ProtoError> {
        if bytes.len() > max_len {
            return Err(ProtoError::Oversized {
                len: bytes.len(),
                max: max_len,
            });
        }
        let value: Value = serde_json::from_slice(bytes)?;
        Self::from_value(value)
    }

    /// Classify an already-parsed JSON value.
    pub fn from_value(value: Value) -> Result<Self, ProtoError> {
        let mut obj = match value {
            Value::Object(obj) => obj,
            Value::Array(_) => return Err(ProtoError::BatchUnsupported),
            _ => return Err(ProtoError::NotJsonRpc("top level is not an object")),
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(ProtoError::NotJsonRpc("missing \"jsonrpc\": \"2.0\""));
        }

        let id = match obj.remove("id") {
            None | Some(Value::Null) => None,
            Some(raw) => Some(
                serde_json::from_value::<RequestId>(raw)
                    .map_err(|_| ProtoError::NotJsonRpc("id must be a string or an integer"))?,
            ),
        };

        if let Some(method) = obj.remove("method") {
            let method = match method {
                Value::String(s) => s,
                _ => return Err(ProtoError::NotJsonRpc("method must be a string")),
            };
            let params = obj.remove("params");
            return Ok(match id {
                Some(id) => Self::Request { id, method, params },
                None => Self::Notification { method, params },
            });
        }

        if let Some(raw_error) = obj.remove("error") {
            let error = serde_json::from_value::<RpcError>(raw_error)
                .map_err(|_| ProtoError::NotJsonRpc("malformed error object"))?;
            return Ok(Self::Error { id, error });
        }

        if let Some(result) = obj.remove("result") {
            let id = id.ok_or(ProtoError::NotJsonRpc("response without an id"))?;
            return Ok(Self::Response { id, result });
        }

        Err(ProtoError::NotJsonRpc(
            "neither a request, a notification nor a response",
        ))
    }

    pub fn id(&self) -> Option<&RequestId> {
        match self {
            Self::Request { id, .. } | Self::Response { id, .. } => Some(id),
            Self::Error { id, .. } => id.as_ref(),
            Self::Notification { .. } => None,
        }
    }

    pub fn method(&self) -> Option<&str> {
        match self {
            Self::Request { method, .. } | Self::Notification { method, .. } => {
                Some(method.as_str())
            }
            Self::Response { .. } | Self::Error { .. } => None,
        }
    }
}
