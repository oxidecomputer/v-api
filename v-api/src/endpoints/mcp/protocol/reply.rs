// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{Body, HttpError, RequestContext};
use http::{Response, StatusCode, header::CONTENT_TYPE};
use serde::Serialize;
use serde_json::value::RawValue;
use v_model::permissions::Caller;

use super::{
    ClientMode, JsonRpcVersion, ProtocolVersion, RequestId, RpcError,
    request::{Message, Method, Request},
};
use crate::{
    endpoints::mcp::tool::{McpToolContext, McpToolError, ServerInfo, ToolDefinition, ToolOutput},
    util::response::to_internal_error,
};

/// The HTTP reply to a message posted to the MCP endpoint
#[derive(Debug)]
pub(crate) enum Reply<'a> {
    Accepted,
    Result(RequestId, McpResult<'a>),
    Error(ErrorReply),
}

/// The HTTP reply to a message that the server could not answer
#[derive(Debug)]
pub(crate) struct ErrorReply {
    status: StatusCode,
    id: Option<RequestId>,
    error: RpcError,
}

/// The result of a request along with the fields that a stateless client
/// expects on every result
#[derive(Debug, Serialize)]
pub(crate) struct McpResult<'a> {
    #[serde(flatten)]
    payload: Payload<'a>,
    #[serde(flatten)]
    stateless: Option<StatelessFields<'a>>,
}

impl Message {
    /// Answer the message on behalf of the caller
    pub(crate) async fn answer<'a, C>(
        self,
        rqctx: &'a RequestContext<C>,
        caller: &Caller<C::AppPermissions>,
    ) -> Reply<'a>
    where
        C: McpToolContext,
    {
        match self {
            Self::Request(request) => request.answer(rqctx, caller).await,
            Self::Notification => Reply::Accepted,
        }
    }
}

impl Request {
    /// Answer the request on behalf of the caller
    async fn answer<'a, C>(
        self,
        rqctx: &'a RequestContext<C>,
        caller: &Caller<C::AppPermissions>,
    ) -> Reply<'a>
    where
        C: McpToolContext,
    {
        let server = rqctx.context().mcp_server();
        let payload = match self.method {
            Method::Discover => Ok(Payload::Discover {
                supported_versions: [ProtocolVersion::V2026_07_28],
                capabilities: ServerCapabilities::default(),
                cache: CacheHint::PUBLIC,
            }),
            Method::Initialize(protocol_version) => Ok(Payload::Initialize {
                protocol_version,
                capabilities: ServerCapabilities::default(),
                server_info: server.info(),
            }),
            Method::Ping => Ok(Payload::Ping {}),
            Method::ListTools => Ok(Payload::ListTools {
                tools: server.definitions(),
                cache: CacheHint::PRIVATE,
            }),
            Method::CallTool(call) => match server.get(&call.name) {
                Some(tool) => Ok(Payload::CallTool(CallToolResult::new(
                    tool.call(rqctx, caller, call.arguments).await,
                ))),
                None => Err(RpcError::InvalidParams(format!(
                    "Unknown tool: {}",
                    call.name
                ))),
            },
        };

        match payload {
            Ok(payload) => Reply::Result(
                self.id,
                McpResult {
                    payload,
                    stateless: match self.mode {
                        ClientMode::Stateless => Some(StatelessFields {
                            result_type: "complete",
                            meta: ResultMeta {
                                server_info: server.info(),
                            },
                        }),
                        ClientMode::Handshake => None,
                    },
                },
            ),
            Err(error) => Reply::Error(self.mode.error(Some(self.id), error)),
        }
    }
}

impl ClientMode {
    /// Build the reply to a request that the server could not answer. A
    /// handshake client is sent its errors with 200, and a stateless client
    /// with the status that the error calls for.
    pub(super) fn error(&self, id: Option<RequestId>, error: RpcError) -> ErrorReply {
        let status = match (self, &error) {
            (Self::Handshake, _) => StatusCode::OK,
            (Self::Stateless, RpcError::MethodNotFound(_)) => StatusCode::NOT_FOUND,
            (Self::Stateless, _) => StatusCode::BAD_REQUEST,
        };
        ErrorReply { status, id, error }
    }
}

impl ErrorReply {
    /// Build the reply to a message that is rejected regardless of the mode
    /// of the client
    pub(super) fn rejected(id: Option<RequestId>, error: RpcError) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            id,
            error,
        }
    }

    /// Convert the reply into an HTTP response
    pub(crate) fn into_response(self) -> Result<Response<Body>, HttpError> {
        JsonRpcResponse::new(self.id, Outcome::Error(ErrorObject::from(self.error)))
            .into_response(self.status)
    }
}

impl Reply<'_> {
    /// Convert the reply into an HTTP response
    pub(crate) fn into_response(self) -> Result<Response<Body>, HttpError> {
        match self {
            Self::Accepted => Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Body::empty())
                .map_err(to_internal_error),
            Self::Result(id, result) => JsonRpcResponse::new(Some(id), Outcome::Result(result))
                .into_response(StatusCode::OK),
            Self::Error(error) => error.into_response(),
        }
    }
}

/// A JSON-RPC response to a request
#[derive(Debug, Serialize)]
struct JsonRpcResponse<'a> {
    jsonrpc: JsonRpcVersion,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<RequestId>,
    #[serde(flatten)]
    outcome: Outcome<'a>,
}

impl<'a> JsonRpcResponse<'a> {
    fn new(id: Option<RequestId>, outcome: Outcome<'a>) -> Self {
        Self {
            jsonrpc: JsonRpcVersion::V2,
            id,
            outcome,
        }
    }

    /// Build an HTTP response with the JSON-RPC response as its body
    fn into_response(self, status: StatusCode) -> Result<Response<Body>, HttpError> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&self).map_err(to_internal_error)?,
            ))
            .map_err(to_internal_error)
    }
}

/// Whether a JSON-RPC response carries a result or an error
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum Outcome<'a> {
    Result(McpResult<'a>),
    Error(ErrorObject),
}

/// The error object of a JSON-RPC response. An unsupported version error lists
/// the versions that the server speaks along with the version that the client
/// asked for.
#[derive(Debug, Serialize)]
struct ErrorObject {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<SupportedVersions>,
}

/// The protocol versions that the server speaks along with the version that a
/// client asked for
#[derive(Debug, Serialize)]
struct SupportedVersions {
    supported: [ProtocolVersion; 3],
    requested: String,
}

impl From<RpcError> for ErrorObject {
    fn from(error: RpcError) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
            data: match error {
                RpcError::UnsupportedVersion(requested) => Some(SupportedVersions {
                    supported: ProtocolVersion::all(),
                    requested,
                }),
                RpcError::Parse(_)
                | RpcError::InvalidRequest(_)
                | RpcError::MethodNotFound(_)
                | RpcError::InvalidParams(_)
                | RpcError::HeaderMismatch(_) => None,
            },
        }
    }
}

/// The fields that a stateless client expects on every result
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatelessFields<'a> {
    result_type: &'static str,
    #[serde(rename = "_meta")]
    meta: ResultMeta<'a>,
}

/// The metadata that the server attaches to a result
#[derive(Debug, Serialize)]
struct ResultMeta<'a> {
    #[serde(rename = "io.modelcontextprotocol/serverInfo")]
    server_info: ServerInfo<'a>,
}

/// The result of a method
#[derive(Debug, Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Payload<'a> {
    Discover {
        supported_versions: [ProtocolVersion; 1],
        capabilities: ServerCapabilities,
        #[serde(flatten)]
        cache: CacheHint,
    },
    Initialize {
        protocol_version: ProtocolVersion,
        capabilities: ServerCapabilities,
        server_info: ServerInfo<'a>,
    },
    Ping {},
    ListTools {
        tools: Vec<ToolDefinition<'a>>,
        #[serde(flatten)]
        cache: CacheHint,
    },
    CallTool(CallToolResult),
}

/// How long a client may cache a result and who may reuse it
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CacheHint {
    ttl_ms: u64,
    cache_scope: &'static str,
}

impl CacheHint {
    const PUBLIC: Self = Self {
        ttl_ms: 0,
        cache_scope: "public",
    };
    const PRIVATE: Self = Self {
        ttl_ms: 0,
        cache_scope: "private",
    };
}

/// The result of a tools/call request
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CallToolResult {
    content: [Content; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    structured_content: Option<Box<RawValue>>,
    is_error: bool,
}

impl CallToolResult {
    /// Build the result of a tool call from what the tool produced
    fn new(output: Result<ToolOutput, McpToolError>) -> Self {
        match output {
            Ok(ToolOutput::Text(text)) => Self {
                content: [Content::Text { text }],
                structured_content: None,
                is_error: false,
            },
            Ok(ToolOutput::Structured(json)) => Self {
                content: [Content::Text {
                    text: json.get().to_string(),
                }],
                structured_content: Some(json),
                is_error: false,
            },
            Err(err) => Self {
                content: [Content::Text { text: err.0 }],
                structured_content: None,
                is_error: true,
            },
        }
    }
}

/// A block of content in a tool result
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Content {
    Text { text: String },
}

/// The capabilities that the server offers to clients. The server offers tools
/// and does not notify clients when its tools change.
#[derive(Debug, Default, Serialize)]
struct ServerCapabilities {
    tools: Empty,
}

/// An empty JSON object
#[derive(Debug, Default, Serialize)]
struct Empty {}
