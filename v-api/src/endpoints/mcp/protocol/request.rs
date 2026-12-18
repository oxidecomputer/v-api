// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use base64::{Engine, prelude::BASE64_STANDARD};
use http::HeaderMap;
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error as _, IgnoredAny},
};
use serde_json::{error::Category, value::RawValue};
use std::collections::BTreeMap;

use super::{ClientMode, ErrorReply, JsonRpcVersion, ProtocolVersion, RequestId, RpcError};

/// A message that a client posted to the MCP endpoint
#[derive(Debug)]
pub(crate) enum Message {
    Request(Request),
    Notification,
}

/// A JSON-RPC request that the server can answer
#[derive(Debug)]
pub(crate) struct Request {
    pub(super) id: RequestId,
    pub(super) mode: ClientMode,
    pub(super) method: Method,
}

/// A method that the server implements along with its parameters
#[derive(Debug)]
pub(super) enum Method {
    Discover,
    Initialize(ProtocolVersion),
    Ping,
    ListTools,
    CallTool(CallToolParams),
}

/// The parameters of a tools/call request
#[derive(Debug, Deserialize)]
pub(super) struct CallToolParams {
    pub(super) name: String,
    #[serde(default, deserialize_with = "present")]
    pub(super) arguments: Option<JsonObject>,
}

/// A JSON object for holding raw text
#[derive(Debug)]
pub(crate) struct JsonObject(Box<RawValue>);

/// The id of a message. It is read on its own so that a message that is
/// otherwise malformed is still answered with its id. A response must carry
/// the id of the request that it answers whenever that id can be read
/// (JSON-RPC 2.0 §5).
#[derive(Debug, Deserialize)]
struct MessageId {
    /// A request must have a string or integer id, and unlike base JSON-RPC
    /// the id may not be null (MCP Basic Protocol §Requests). A null id is
    /// therefore malformed rather than the mark of a notification.
    #[serde(default, deserialize_with = "present")]
    id: Option<RequestId>,
}

/// The members that every JSON-RPC request and notification carries. MCP
/// parameters are always a JSON object.
#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(rename = "jsonrpc")]
    _version: JsonRpcVersion,
    method: String,
    #[serde(default, deserialize_with = "present")]
    params: Option<JsonObject>,
}

/// The MCP headers that a request was sent with
#[derive(Debug)]
struct Headers {
    protocol_version: Option<ProtocolVersion>,
    method: Option<String>,
    name: Option<String>,
}

/// Parameters that every request may carry. The existence of _meta is spec
/// dependent. Eventually we will drop them.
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

/// The parameters of an initialize request. We only evaluate the protocol
/// version, but a client must declare its capabilities and describe itself
/// as well.
#[derive(Debug, Deserialize)]
struct InitializeParams {
    #[serde(rename = "protocolVersion")]
    protocol_version: String,
    #[serde(rename = "capabilities")]
    _capabilities: ClientCapabilities,
    #[serde(rename = "clientInfo")]
    _client_info: ClientInfo,
}

/// The name and version of the client that sends an initialize request
#[derive(Debug, Deserialize)]
struct ClientInfo {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "version")]
    _version: String,
}

impl Message {
    /// Read a message that a client posted
    pub(crate) fn read(headers: &HeaderMap, body: &[u8]) -> Result<Self, ErrorReply> {
        // We need to extact the id first so that we can use it for error replies
        let id = serde_json::from_slice::<MessageId>(body)
            .map_err(|err| match err.classify() {
                Category::Syntax | Category::Eof | Category::Io => RpcError::Parse(err.to_string()),
                Category::Data => {
                    RpcError::InvalidRequest("A message must be an object with a valid id")
                }
            })
            .map_err(|error| ErrorReply::rejected(None, error))?
            .id;
        let envelope = serde_json::from_slice::<Envelope>(body).map_err(|_| {
            ErrorReply::rejected(
                id.clone(),
                RpcError::InvalidRequest(
                    "A message must carry jsonrpc \"2.0\", the name of its method, and any parameters as an object",
                ),
            )
        })?;
        // A notification that names a protocol version that the server does not
        // speak is rejected as well (2025-11-25 Transports §Protocol Version Header)
        let headers =
            Headers::read(headers).map_err(|error| ErrorReply::rejected(id.clone(), error))?;

        match id {
            Some(id) => Request::new(&headers, id, envelope).map(Self::Request),
            None => Ok(Self::Notification),
        }
    }
}

impl Request {
    /// Build a request from the envelope and headers that it was sent with
    fn new(headers: &Headers, id: RequestId, envelope: Envelope) -> Result<Self, ErrorReply> {
        let params = envelope.params.as_ref();
        let mode = decode::<RequestParams>(params)
            .and_then(|request| ClientMode::compute(headers, &envelope.method, &request.meta))
            .map_err(|error| ErrorReply::rejected(Some(id.clone()), error))?;
        let method = Method::new(mode, headers, &envelope.method, params)
            .map_err(|error| mode.error(Some(id.clone()), error))?;

        Ok(Self { id, mode, method })
    }
}

impl Method {
    /// Construct a method that can be executed
    fn new(
        mode: ClientMode,
        headers: &Headers,
        name: &str,
        params: Option<&JsonObject>,
    ) -> Result<Self, RpcError> {
        match (mode, name) {
            (ClientMode::Stateless, "server/discover") => Ok(Self::Discover),
            (ClientMode::Handshake, "initialize") => {
                decode::<InitializeParams>(params).map(|params| {
                    Self::Initialize(ProtocolVersion::negotiate(&params.protocol_version))
                })
            }
            (ClientMode::Handshake, "ping") => Ok(Self::Ping),
            (ClientMode::Stateless | ClientMode::Handshake, "tools/list") => Ok(Self::ListTools),
            (ClientMode::Handshake, "tools/call") => {
                decode::<CallToolParams>(params).map(Self::CallTool)
            }
            // A stateless tools/call request must name its tool in the
            // Mcp-Name header as well.
            (ClientMode::Stateless, "tools/call") => {
                decode::<CallToolParams>(params).and_then(|call| {
                    (headers.name.as_deref() == Some(call.name.as_str()))
                        .then_some(Self::CallTool(call))
                        .ok_or(RpcError::HeaderMismatch(
                            "The Mcp-Name header does not match the tool name",
                        ))
                })
            }
            (ClientMode::Stateless | ClientMode::Handshake, name) => {
                Err(RpcError::MethodNotFound(name.to_string()))
            }
        }
    }
}

impl ClientMode {
    /// Determine the client mode that this request is operation over
    fn compute(headers: &Headers, method: &str, meta: &RequestMeta) -> Result<Self, RpcError> {
        let meta_version = meta
            .protocol_version
            .as_deref()
            .map(ProtocolVersion::parse)
            .transpose()?;

        match (headers.protocol_version, meta_version) {
            // Only initialize may omit the version because a client sends it
            // before the version has been agreed on. Clients that never send
            // the header speak 2025-03-26 and we do not support that
            // revision (2026-07-28 Streamable HTTP).
            (None, None) if method == "initialize" => Ok(Self::Handshake),
            (None, None) => Err(RpcError::HeaderMismatch(
                "Missing MCP-Protocol-Version header",
            )),
            (Some(ProtocolVersion::V2026_07_28), None) => Err(RpcError::InvalidParams(
                "Missing io.modelcontextprotocol/protocolVersion in _meta".to_string(),
            )),
            (Some(ProtocolVersion::V2025_11_25 | ProtocolVersion::V2025_06_18), None) => {
                Ok(Self::Handshake)
            }
            (Some(header_version), Some(meta_version)) if header_version == meta_version => {
                match header_version {
                    ProtocolVersion::V2026_07_28 => Self::stateless(headers, method, meta),
                    // A handshake version in _meta that the header agrees with
                    // is a handshake request that carries extra metadata
                    ProtocolVersion::V2025_11_25 | ProtocolVersion::V2025_06_18 => {
                        Ok(Self::Handshake)
                    }
                }
            }
            (None, Some(_)) | (Some(_), Some(_)) => Err(RpcError::HeaderMismatch(
                "The MCP-Protocol-Version header does not match the request",
            )),
        }
    }

    /// Get the mode of a client whose request declares the 2026-07-28 version
    /// in both its header and its _meta
    fn stateless(headers: &Headers, method: &str, meta: &RequestMeta) -> Result<Self, RpcError> {
        let method_matches = headers.method.as_deref() == Some(method);

        match (method_matches, &meta.client_capabilities) {
            (false, _) => Err(RpcError::HeaderMismatch(
                "The Mcp-Method header does not match the request",
            )),
            (true, None) => Err(RpcError::InvalidParams(
                "Missing client capabilities".to_string(),
            )),
            (true, Some(_)) => Ok(Self::Stateless),
        }
    }
}

impl ProtocolVersion {
    /// Read a version that a client declared. A version that the server does
    /// not speak is unsupported.
    fn parse(version: &str) -> Result<Self, RpcError> {
        Self::all()
            .into_iter()
            .find(|supported| supported.as_str() == version)
            .ok_or_else(|| RpcError::UnsupportedVersion(version.to_string()))
    }

    /// Get the handshake revision that is offered to a client that requests the
    /// version. A client that requests any version other than a handshake
    /// revision is offered the latest one.
    fn negotiate(version: &str) -> Self {
        match Self::parse(version) {
            Ok(version @ (Self::V2025_11_25 | Self::V2025_06_18)) => version,
            Ok(Self::V2026_07_28) | Err(_) => Self::V2025_11_25,
        }
    }
}

impl Headers {
    /// Read the MCP headers of a request. A protocol version that the server
    /// does not speak is unsupported.
    fn read(headers: &HeaderMap) -> Result<Self, RpcError> {
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());

        Ok(Self {
            protocol_version: header("mcp-protocol-version")
                .map(ProtocolVersion::parse)
                .transpose()?,
            method: header("mcp-method").map(str::to_string),
            name: header("mcp-name").and_then(decode_name),
        })
    }
}

/// Decode the value of an Mcp-Name header. A name that is not safe as header
/// text is sent in the form =?base64?...?= and a name that fails to decode
/// is treated as absent.
fn decode_name(value: &str) -> Option<String> {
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
}

impl JsonObject {
    /// Get the JSON text of the object
    pub(crate) fn get(&self) -> &str {
        self.0.get()
    }
}

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        serde_json::from_str::<BTreeMap<String, IgnoredAny>>(raw.get())
            .map(|_| Self(raw))
            .map_err(|_| D::Error::custom("expected a JSON object"))
    }
}

/// Read a member that may be omitted but must hold a value when it is present.
/// A member that is present with a null value is malformed rather than omitted.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Decode the parameters of a request. A request without parameters is read as
/// an empty object.
fn decode<T>(params: Option<&JsonObject>) -> Result<T, RpcError>
where
    T: DeserializeOwned,
{
    serde_json::from_str(params.map_or("{}", JsonObject::get))
        .map_err(|err| RpcError::InvalidParams(format!("Invalid params: {err}")))
}
