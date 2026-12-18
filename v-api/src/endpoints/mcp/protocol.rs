// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use base64::{Engine, prelude::BASE64_STANDARD};
use dropshot::{Body, HttpError, RequestContext};
use http::{HeaderMap, Response, StatusCode, header::CONTENT_TYPE};
use serde::{Deserialize, Serialize, Serializer, de::DeserializeOwned};
use serde_json::value::RawValue;
use thiserror::Error;
use v_model::permissions::Caller;

use super::tool::{
    McpToolContext, McpToolError, McpToolServer, ServerInfo, ToolDefinition, ToolOutput,
};
use crate::{context::ApiContext, util::response::to_internal_error};

/// The identifier that a client gives a JSON-RPC request
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum RequestId {
    Number(i64),
    String(String),
}

/// A JSON-RPC message that a client posts to the MCP endpoint
#[derive(Debug, Deserialize)]
struct Message {
    id: Option<RequestId>,
    method: String,
    params: Option<Box<RawValue>>,
}

/// The parameters that every request may carry
#[derive(Debug, Deserialize)]
struct RequestParams {
    #[serde(rename = "_meta", default)]
    meta: RequestMeta,
}

/// The protocol fields that a stateless client sends with every request
#[derive(Debug, Default, Deserialize)]
struct RequestMeta {
    #[serde(rename = "io.modelcontextprotocol/protocolVersion")]
    protocol_version: Option<String>,
    #[serde(rename = "io.modelcontextprotocol/clientCapabilities")]
    client_capabilities: Option<ClientCapabilities>,
}

/// The capabilities that a client declares. The server does not use any of them.
#[derive(Debug, Deserialize)]
struct ClientCapabilities {}

/// The parameters of an initialize request
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    protocol_version: Option<String>,
}

/// The parameters of a tools/call request
#[derive(Debug, Deserialize)]
struct CallToolParams {
    name: String,
    arguments: Option<Box<RawValue>>,
}

/// A protocol revision that the server speaks
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolVersion {
    V2026_07_28,
    V2025_11_25,
    V2025_06_18,
    V2025_03_26,
}

impl ProtocolVersion {
    fn all() -> [Self; 4] {
        [
            Self::V2026_07_28,
            Self::V2025_11_25,
            Self::V2025_06_18,
            Self::V2025_03_26,
        ]
    }

    fn parse(version: &str) -> Option<Self> {
        Self::all()
            .into_iter()
            .find(|supported| supported.as_str() == version)
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::V2026_07_28 => "2026-07-28",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_03_26 => "2025-03-26",
        }
    }

    /// Check whether clients of this version start with an initialize handshake
    fn has_handshake(&self) -> bool {
        *self != Self::V2026_07_28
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
enum Revision {
    /// The client sends its protocol fields with every request (2026-07-28)
    Stateless,
    /// The client agreed on a protocol version through an initialize handshake
    Handshake,
}

/// A JSON-RPC request that the server answers
#[derive(Debug)]
struct Request {
    id: RequestId,
    revision: Revision,
    method: Method,
}

/// A method that the server implements
#[derive(Debug)]
enum Method {
    Discover,
    Initialize {
        version: Option<String>,
    },
    Ping,
    ListTools,
    CallTool {
        name: String,
        arguments: Option<Box<RawValue>>,
    },
}

/// An error that the server answers a request with
#[derive(Debug, Error)]
enum RpcError {
    #[error("Parse error: {0}")]
    Parse(String),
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
            Self::MethodNotFound(_) => -32601,
            Self::InvalidParams(_) => -32602,
            Self::HeaderMismatch(_) => -32020,
            Self::UnsupportedVersion(_) => -32022,
        }
    }
}

impl Serialize for RpcError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        ErrorObject {
            code: self.code(),
            message: self.to_string(),
            data: match self {
                Self::UnsupportedVersion(requested) => Some(SupportedVersions {
                    supported: ProtocolVersion::all(),
                    requested,
                }),
                _ => None,
            },
        }
        .serialize(serializer)
    }
}

/// The error object of a JSON-RPC response
#[derive(Debug, Serialize)]
struct ErrorObject<'a> {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<SupportedVersions<'a>>,
}

/// The protocol versions that the server speaks along with the version that a client asked for
#[derive(Debug, Serialize)]
struct SupportedVersions<'a> {
    supported: [ProtocolVersion; 4],
    requested: &'a str,
}

/// The version of JSON-RPC that the server speaks
#[derive(Debug, Serialize)]
enum JsonRpcVersion {
    #[serde(rename = "2.0")]
    V2,
}

/// A JSON-RPC response to a request
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum JsonRpcResponse<'a> {
    Result {
        jsonrpc: JsonRpcVersion,
        id: RequestId,
        result: McpResult<'a>,
    },
    Error {
        jsonrpc: JsonRpcVersion,
        id: Option<RequestId>,
        error: RpcError,
    },
}

/// The result of a request along with the fields that the client's revision requires
#[derive(Debug, Serialize)]
struct McpResult<'a> {
    #[serde(flatten)]
    payload: Payload<'a>,
    #[serde(flatten)]
    stateless: Option<StatelessFields<'a>>,
}

/// The fields that a stateless client expects on every result
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StatelessFields<'a> {
    result_type: ResultType,
    #[serde(rename = "_meta")]
    meta: ResultMeta<'a>,
}

/// Whether a result is the complete answer to a request
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum ResultType {
    Complete,
}

/// The metadata that the server attaches to a result
#[derive(Debug, Serialize)]
struct ResultMeta<'a> {
    #[serde(rename = "io.modelcontextprotocol/serverInfo")]
    server_info: ServerInfo<'a>,
}

/// The result of a method
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Payload<'a> {
    Discover(DiscoverResult),
    Initialize(InitializeResult<'a>),
    Ping(PingResult),
    ListTools(ListToolsResult<'a>),
    CallTool(CallToolResult),
}

/// The result of a server/discover request
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoverResult {
    supported_versions: [ProtocolVersion; 1],
    capabilities: ServerCapabilities,
}

/// The result of an initialize request
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InitializeResult<'a> {
    protocol_version: ProtocolVersion,
    capabilities: ServerCapabilities,
    server_info: ServerInfo<'a>,
}

/// The result of a ping request
#[derive(Debug, Serialize)]
struct PingResult {}

/// The result of a tools/list request
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ListToolsResult<'a> {
    tools: Vec<ToolDefinition<'a>>,
    ttl_ms: u64,
    cache_scope: CacheScope,
}

/// Who may reuse a result that a client caches
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
enum CacheScope {
    Private,
}

/// The result of a tools/call request
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CallToolResult {
    content: Vec<Content>,
    #[serde(skip_serializing_if = "Option::is_none")]
    structured_content: Option<Box<RawValue>>,
    is_error: bool,
}

impl CallToolResult {
    /// Build the result of a tool call from what the tool produced
    fn new(output: Result<ToolOutput, McpToolError>) -> Self {
        match output {
            Ok(ToolOutput::Text(text)) => Self {
                content: vec![Content::Text { text }],
                structured_content: None,
                is_error: false,
            },
            Ok(ToolOutput::Structured(json)) => Self {
                content: vec![Content::Text {
                    text: json.get().to_string(),
                }],
                structured_content: Some(json),
                is_error: false,
            },
            Err(err) => Self {
                content: vec![Content::Text { text: err.0 }],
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

/// The capabilities that the server offers to clients
#[derive(Debug, Default, Serialize)]
struct ServerCapabilities {
    tools: ToolsCapability,
}

/// The tool capability. The server does not notify clients when its tools change.
#[derive(Debug, Default, Serialize)]
struct ToolsCapability {}

/// The HTTP reply to a message posted to the MCP endpoint
#[derive(Debug)]
enum Reply<'a> {
    Accepted,
    Result {
        id: RequestId,
        result: McpResult<'a>,
    },
    Error {
        status: StatusCode,
        id: Option<RequestId>,
        error: RpcError,
    },
}

impl Reply<'_> {
    /// Build the reply to a request that is rejected regardless of the client's revision
    fn rejected(id: RequestId, error: RpcError) -> Self {
        Self::Error {
            status: StatusCode::BAD_REQUEST,
            id: Some(id),
            error,
        }
    }

    /// Convert the reply into an HTTP response
    fn into_response(self) -> Result<Response<Body>, HttpError> {
        match self {
            Self::Accepted => Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Body::empty())
                .map_err(to_internal_error),
            Self::Result { id, result } => json_response(
                StatusCode::OK,
                JsonRpcResponse::Result {
                    jsonrpc: JsonRpcVersion::V2,
                    id,
                    result,
                },
            ),
            Self::Error { status, id, error } => json_response(
                status,
                JsonRpcResponse::Error {
                    jsonrpc: JsonRpcVersion::V2,
                    id,
                    error,
                },
            ),
        }
    }
}

/// Build an HTTP response with a JSON-RPC response as its body
fn json_response(status: StatusCode, body: JsonRpcResponse) -> Result<Response<Body>, HttpError> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_string(&body).map_err(to_internal_error)?,
        ))
        .map_err(to_internal_error)
}

/// Answer a message that the caller posted to the MCP endpoint
pub(crate) async fn reply<C>(
    rqctx: &RequestContext<C>,
    caller: &Caller<C::AppPermissions>,
    body: &[u8],
) -> Result<Response<Body>, HttpError>
where
    C: McpToolContext,
{
    match serde_json::from_slice::<Message>(body) {
        Ok(Message { id: None, .. }) => Reply::Accepted,
        Ok(Message {
            id: Some(id),
            method,
            params,
        }) => match Request::parse(rqctx.request.headers(), id, &method, params) {
            Ok(request) => request.answer(rqctx, caller).await,
            Err(reply) => reply,
        },
        Err(err) => Reply::Error {
            status: StatusCode::BAD_REQUEST,
            id: None,
            error: RpcError::Parse(err.to_string()),
        },
    }
    .into_response()
}

/// Decode the parameters of a request. A request without parameters is read as an empty object.
fn decode<T>(params: Option<&RawValue>) -> Result<T, RpcError>
where
    T: DeserializeOwned,
{
    serde_json::from_str(params.map_or("{}", RawValue::get))
        .map_err(|err| RpcError::InvalidParams(format!("Invalid params: {err}")))
}

/// Get the value of a header as a string
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Get the value of the Mcp-Name header, which carries values that are not safe as header text
/// in the form =?base64?...?=
fn name_header(headers: &HeaderMap) -> Option<String> {
    header(headers, "mcp-name").and_then(|value| {
        match value
            .strip_prefix("=?base64?")
            .and_then(|value| value.strip_suffix("?="))
        {
            Some(encoded) => BASE64_STANDARD
                .decode(encoded)
                .ok()
                .and_then(|decoded| String::from_utf8(decoded).ok()),
            None => Some(value.to_string()),
        }
    })
}

impl Request {
    /// Parse a JSON-RPC request along with the HTTP headers that it was sent with
    fn parse(
        headers: &HeaderMap,
        id: RequestId,
        method: &str,
        params: Option<Box<RawValue>>,
    ) -> Result<Self, Reply<'static>> {
        let revision = decode::<RequestParams>(params.as_deref())
            .and_then(|params| Revision::of(headers, method, &params.meta))
            .map_err(|error| Reply::rejected(id.clone(), error))?;
        let method = match (revision, method) {
            (Revision::Stateless, "server/discover") => Ok(Method::Discover),
            (Revision::Handshake, "initialize") => decode::<InitializeParams>(params.as_deref())
                .map(|params| Method::Initialize {
                    version: params.protocol_version,
                }),
            (Revision::Handshake, "ping") => Ok(Method::Ping),
            (_, "tools/list") => Ok(Method::ListTools),
            (_, "tools/call") => decode::<CallToolParams>(params.as_deref())
                .and_then(|params| Method::call_tool(headers, revision, params)),
            (_, method) => Err(RpcError::MethodNotFound(method.to_string())),
        }
        .map_err(|error| revision.error(id.clone(), error))?;

        Ok(Self {
            id,
            revision,
            method,
        })
    }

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
            Method::Discover => Ok(Payload::Discover(DiscoverResult {
                supported_versions: [ProtocolVersion::V2026_07_28],
                capabilities: ServerCapabilities::default(),
            })),
            Method::Initialize { version } => Ok(Payload::Initialize(InitializeResult {
                protocol_version: version
                    .as_deref()
                    .and_then(ProtocolVersion::parse)
                    .filter(ProtocolVersion::has_handshake)
                    .unwrap_or(ProtocolVersion::V2025_11_25),
                capabilities: ServerCapabilities::default(),
                server_info: server.info(),
            })),
            Method::Ping => Ok(Payload::Ping(PingResult {})),
            Method::ListTools => Ok(Payload::ListTools(ListToolsResult {
                tools: server.definitions(),
                ttl_ms: 0,
                cache_scope: CacheScope::Private,
            })),
            Method::CallTool { name, arguments } => match server.get(&name) {
                Some(tool) => Ok(Payload::CallTool(CallToolResult::new(
                    tool.call(rqctx, caller, arguments).await,
                ))),
                None => Err(RpcError::InvalidParams(format!("Unknown tool: {name}"))),
            },
        };

        match payload {
            Ok(payload) => Reply::Result {
                id: self.id,
                result: self.revision.result(server, payload),
            },
            Err(error) => self.revision.error(self.id, error),
        }
    }
}

impl Method {
    /// Build a tools/call request from its parameters and the headers that it was sent with
    fn call_tool(
        headers: &HeaderMap,
        revision: Revision,
        params: CallToolParams,
    ) -> Result<Self, RpcError> {
        match (revision, name_header(headers)) {
            (Revision::Stateless, header) if header.as_deref() != Some(params.name.as_str()) => {
                Err(RpcError::HeaderMismatch(
                    "The Mcp-Name header does not match the tool name",
                ))
            }
            _ => Ok(Self::CallTool {
                name: params.name,
                arguments: params.arguments,
            }),
        }
    }
}

impl Revision {
    /// Get how the client of a request speaks to the server
    fn of(headers: &HeaderMap, method: &str, meta: &RequestMeta) -> Result<Self, RpcError> {
        let header_version = header(headers, "mcp-protocol-version");

        match meta.protocol_version.as_deref() {
            Some(requested) => match ProtocolVersion::parse(requested) {
                Some(ProtocolVersion::V2026_07_28)
                    if header_version != Some(requested)
                        || header(headers, "mcp-method") != Some(method) =>
                {
                    Err(RpcError::HeaderMismatch(
                        "The MCP headers do not match the request",
                    ))
                }
                Some(ProtocolVersion::V2026_07_28) if meta.client_capabilities.is_none() => Err(
                    RpcError::InvalidParams("Missing client capabilities".to_string()),
                ),
                Some(ProtocolVersion::V2026_07_28) => Ok(Self::Stateless),
                _ => Err(RpcError::UnsupportedVersion(requested.to_string())),
            },
            None => match header_version {
                Some(version) if ProtocolVersion::parse(version).is_none() => {
                    Err(RpcError::UnsupportedVersion(version.to_string()))
                }
                _ => Ok(Self::Handshake),
            },
        }
    }

    /// Build the error reply for a request
    fn error(&self, id: RequestId, error: RpcError) -> Reply<'static> {
        let status = match (self, &error) {
            (Self::Handshake, _) => StatusCode::OK,
            (Self::Stateless, RpcError::MethodNotFound(_)) => StatusCode::NOT_FOUND,
            (Self::Stateless, _) => StatusCode::BAD_REQUEST,
        };
        Reply::Error {
            status,
            id: Some(id),
            error,
        }
    }

    /// Wrap a payload in the fields that the revision requires of every result
    fn result<'a, C>(&self, server: &'a McpToolServer<C>, payload: Payload<'a>) -> McpResult<'a>
    where
        C: ApiContext,
    {
        McpResult {
            payload,
            stateless: match self {
                Self::Stateless => Some(StatelessFields {
                    result_type: ResultType::Complete,
                    meta: ResultMeta {
                        server_info: server.info(),
                    },
                }),
                Self::Handshake => None,
            },
        }
    }
}
