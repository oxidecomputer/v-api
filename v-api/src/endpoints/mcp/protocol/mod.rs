// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use serde::{Deserialize, Serialize, Serializer};
use thiserror::Error;

use self::reply::ErrorReply;
pub(crate) use self::request::{JsonObject, Message};

mod reply;
mod request;

/// A protocol version that the server speaks
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolVersion {
    V2026_07_28,
    V2025_11_25,
    V2025_06_18,
}

impl ProtocolVersion {
    fn all() -> [Self; 3] {
        [Self::V2026_07_28, Self::V2025_11_25, Self::V2025_06_18]
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::V2026_07_28 => "2026-07-28",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2025_06_18 => "2025-06-18",
        }
    }
}

impl Serialize for ProtocolVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// How a client speaks to the server
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientMode {
    /// The client sends its protocol fields with every request (2026-07-28)
    Stateless,
    /// The client agreed on a protocol version through an initialize handshake
    Handshake,
}

/// The identifier that a client gives a JSON-RPC request
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum RequestId {
    Number(i64),
    String(String),
}

/// The version of JSON-RPC that the server speaks
#[derive(Debug, Deserialize, Serialize)]
enum JsonRpcVersion {
    #[serde(rename = "2.0")]
    V2,
}

/// An error that the server answers a message with
#[derive(Debug, Error)]
pub(crate) enum RpcError {
    #[error("Parse error: {0}")]
    Parse(String),
    #[error("Invalid request: {0}")]
    InvalidRequest(&'static str),
    #[error("Method not found: {0}")]
    MethodNotFound(String),
    #[error("{0}")]
    InvalidParams(String),
    #[error("{0}")]
    HeaderMismatch(&'static str),
    #[error("Unsupported protocol version")]
    UnsupportedVersion(String),
}

impl RpcError {
    fn code(&self) -> i64 {
        match self {
            Self::Parse(_) => -32700,
            Self::InvalidRequest(_) => -32600,
            Self::MethodNotFound(_) => -32601,
            Self::InvalidParams(_) => -32602,
            Self::HeaderMismatch(_) => -32020,
            Self::UnsupportedVersion(_) => -32022,
        }
    }
}
