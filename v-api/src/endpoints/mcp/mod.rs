// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{
    Body, ErrorStatusCode, HttpError, HttpResponseOk, HttpResponseTemporaryRedirect,
    RequestContext, UntypedBody,
};
use http::{
    HeaderMap, Response,
    header::{AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::instrument;
use v_model::permissions::PermissionStorage;

use crate::{
    authn::audience::Audience,
    context::{ApiContext, VContext},
    endpoints::login::oauth::{
        OAuthProviderName,
        flow::{
            code::{AuthorizationQuery, authz_code_redirect},
            error::OAuthErrorResponse,
        },
    },
    permissions::VAppPermission,
    util::response::{forbidden, not_found, to_internal_error},
};

use self::protocol::Message;
pub use self::tool::{McpTool, McpToolContext, McpToolError, McpToolServer, McpToolServerError};

mod protocol;
mod tool;

/// The HTTP response of the MCP endpoint
pub type McpResponse = Response<Body>;

/// The metadata of the OAuth authorization server as defined by RFC 8414. It
/// describes the endpoints that are shared by every login provider.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct AuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    jwks_uri: String,
    token_endpoint: String,
    scopes_supported: Vec<String>,
    response_types_supported: Vec<String>,
    response_modes_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    authorization_response_iss_parameter_supported: bool,
}

impl AuthorizationServerMetadata {
    fn new(issuer: &str, scopes: &[String]) -> Self {
        Self {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/oauth/authorize"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            token_endpoint: format!("{issuer}/oauth/token"),
            scopes_supported: scopes.to_vec(),
            response_types_supported: vec!["code".to_string()],
            response_modes_supported: vec!["query".to_string()],
            grant_types_supported: vec!["authorization_code".to_string()],
            code_challenge_methods_supported: vec!["S256".to_string()],
            // A public client is the PKCE client that a provider is configured with, and it
            // authenticates with no secret
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "none".to_string(),
            ],
            authorization_response_iss_parameter_supported: true,
        }
    }
}

/// Get the provider that MCP clients sign in through
fn mcp_provider(provider: Option<&OAuthProviderName>) -> Result<&OAuthProviderName, HttpError> {
    provider.ok_or_else(|| not_found("No MCP provider is configured"))
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn oauth_authorization_server_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
) -> Result<HttpResponseOk<AuthorizationServerMetadata>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    mcp_provider(ctx.mcp_provider()).map(|_| {
        HttpResponseOk(AuthorizationServerMetadata::new(
            ctx.public_url(),
            ctx.mcp_scopes(),
        ))
    })
}

/// Start an authorization code login through the MCP provider
#[instrument(skip(rqctx), err(Debug))]
pub async fn authorize_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    query: AuthorizationQuery,
) -> Result<HttpResponseTemporaryRedirect, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    authz_code_redirect(ctx, mcp_provider(ctx.mcp_provider())?, query).await
}

/// The metadata of the MCP endpoint as a protected resource as defined by RFC 9728
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Vec<String>,
    bearer_methods_supported: Vec<String>,
}

impl ProtectedResourceMetadata {
    fn new<T>(ctx: &VContext<T>) -> Self
    where
        T: VAppPermission,
    {
        Self {
            resource: Audience::Mcp.uri(ctx.public_url()),
            authorization_servers: vec![ctx.public_url().to_string()],
            scopes_supported: ctx.mcp_scopes().to_vec(),
            bearer_methods_supported: vec!["header".to_string()],
        }
    }

    /// Get the URL that the metadata is served at (RFC 9728 §3.1)
    fn url(public_url: &str) -> String {
        format!("{public_url}/.well-known/oauth-protected-resource/mcp")
    }

    /// Challenge a caller that could not be authenticated to obtain a token for the resource.
    /// Errors other than a failure to authenticate are returned unchanged.
    fn challenge_unauthenticated(
        &self,
        public_url: &str,
        headers: &HeaderMap,
        error: HttpError,
    ) -> HttpError {
        let unauthenticated = error.status_code == ErrorStatusCode::UNAUTHORIZED;
        let presented_token = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));

        match unauthenticated {
            true => error
                .with_header(
                    WWW_AUTHENTICATE,
                    self.challenge(public_url, presented_token),
                )
                .unwrap_or_else(to_internal_error),
            false => error,
        }
    }

    /// Get the challenge that tells a client how to obtain a token for the resource (RFC 9728
    /// §5.1). A request that presented a bearer token is told that its token is invalid (RFC 6750 §3.1).
    fn challenge(&self, public_url: &str, presented_token: bool) -> String {
        let parameters = [
            presented_token.then(|| r#"error="invalid_token""#.to_string()),
            Some(format!(r#"resource_metadata="{}""#, Self::url(public_url))),
            (!self.scopes_supported.is_empty())
                .then(|| format!(r#"scope="{}""#, self.scopes_supported.join(" "))),
        ];
        format!(
            "Bearer {}",
            parameters
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Get the metadata of the MCP endpoint as a protected resource
#[instrument(skip(rqctx), err(Debug))]
pub async fn oauth_protected_resource_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
) -> Result<HttpResponseOk<ProtectedResourceMetadata>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    mcp_provider(ctx.mcp_provider()).map(|_| HttpResponseOk(ProtectedResourceMetadata::new(ctx)))
}

/// Answer a message that an MCP client posts to the MCP endpoint
#[instrument(skip(rqctx, body), err(Debug))]
pub async fn mcp_op<C>(
    rqctx: &RequestContext<C>,
    body: UntypedBody,
) -> Result<McpResponse, HttpError>
where
    C: McpToolContext,
    C::AppPermissions: PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let metadata = mcp_provider(ctx.mcp_provider()).map(|_| ProtectedResourceMetadata::new(ctx))?;
    let headers = rqctx.request.headers();

    // We do not allow browsers acting as MCP clients. Every request that
    // carries an Origin header is refused. This also protects local
    // deployments from DNS rebinding (2025-11-25 Transports §Security Warning).
    let caller = match headers.get(ORIGIN) {
        Some(_) => Err(forbidden()),
        None => ctx
            .get_caller_for(rqctx, Audience::Mcp)
            .await
            .map_err(|error| {
                metadata.challenge_unauthenticated(
                    ctx.public_url(),
                    headers,
                    HttpError::from(error),
                )
            }),
    }?;

    match Message::read(headers, body.as_bytes()) {
        Ok(message) => message.answer(rqctx, &caller).await.into_response(),
        Err(rejection) => rejection.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, sync::Arc};

    use async_trait::async_trait;
    use chrono::{TimeDelta, Utc};
    use dropshot::{
        ApiDescription, ConfigDropshot, HttpError, HttpResponseUpdatedNoContent, HttpServer, Path,
        RequestContext, ServerBuilder, UntypedBody,
    };
    use http::header::{AUTHORIZATION, CONTENT_TYPE, ORIGIN, WWW_AUTHENTICATE};
    use newtype_uuid::TypedUuid;
    use schemars::JsonSchema;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use uuid::Uuid;
    use v_model::{
        AccessToken, ApiUser, ApiUserInfo,
        permissions::{Caller, Permissions},
        storage::{MockAccessGroupStore, MockAccessTokenStore, MockApiUserStore},
    };

    use super::{
        AuthorizationServerMetadata, McpResponse, McpTool, McpToolContext, McpToolError,
        McpToolServer, McpToolServerError, ProtectedResourceMetadata, mcp_op, mcp_provider,
    };
    use crate::{
        authn::{audience::Audience, jwt::UserClaims},
        config::ResolvedOAuthConfig,
        context::{
            ApiContext, VContext,
            test_mocks::{MockStorage, mock_context},
        },
        endpoints::login::oauth::{OAuthProviderName, remote::google::GoogleOAuthProvider},
        permissions::VPermission,
    };

    /// The metadata uses the field names of RFC 8414 and places every endpoint under the issuer.
    #[test]
    fn authorization_server_metadata_describes_shared_endpoints() {
        let metadata =
            AuthorizationServerMetadata::new("https://api.example.com", &["read".to_string()]);

        assert_eq!(
            serde_json::to_value(metadata).unwrap(),
            json!({
                "issuer": "https://api.example.com",
                "authorization_endpoint": "https://api.example.com/oauth/authorize",
                "jwks_uri": "https://api.example.com/.well-known/jwks.json",
                "token_endpoint": "https://api.example.com/oauth/token",
                "scopes_supported": ["read"],
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                    "none",
                ],
                "authorization_response_iss_parameter_supported": true,
            })
        );
    }

    /// The MCP endpoints are not found until an MCP provider is configured.
    #[test]
    fn mcp_endpoints_require_a_provider() {
        assert_eq!(404, mcp_provider(None).unwrap_err().status_code.as_u16());
        assert_eq!(
            Ok(&OAuthProviderName::GitHub),
            mcp_provider(Some(&OAuthProviderName::GitHub)).map_err(|err| err.status_code)
        );
    }

    /// A context that serves a single tool that echoes its message back
    struct TestContext {
        v: VContext<VPermission>,
        mcp: McpToolServer<TestContext>,
    }

    impl ApiContext for TestContext {
        type AppPermissions = VPermission;
        fn v_ctx(&self) -> &VContext<VPermission> {
            &self.v
        }
    }

    impl McpToolContext for TestContext {
        fn mcp_server(&self) -> &McpToolServer<Self> {
            &self.mcp
        }
    }

    #[derive(Deserialize, JsonSchema)]
    struct EchoArguments {
        message: String,
    }

    struct Echo;

    #[async_trait]
    impl McpTool<TestContext> for Echo {
        type Arguments = EchoArguments;
        type Output = String;

        fn name(&self) -> &str {
            "echo"
        }

        fn description(&self) -> &str {
            "Echo the message back"
        }

        async fn call(
            &self,
            _rqctx: &RequestContext<TestContext>,
            _caller: &Caller<VPermission>,
            arguments: EchoArguments,
        ) -> Result<String, McpToolError> {
            Ok(arguments.message)
        }
    }

    #[derive(Serialize, JsonSchema)]
    struct Measurement {
        length: usize,
    }

    struct Measure;

    #[async_trait]
    impl McpTool<TestContext> for Measure {
        type Arguments = EchoArguments;
        type Output = Measurement;

        fn name(&self) -> &str {
            "measure"
        }

        fn description(&self) -> &str {
            "Measure the length of the message"
        }

        async fn call(
            &self,
            _rqctx: &RequestContext<TestContext>,
            _caller: &Caller<VPermission>,
            arguments: EchoArguments,
        ) -> Result<Measurement, McpToolError> {
            Ok(Measurement {
                length: arguments.message.len(),
            })
        }
    }

    struct Shout;

    #[async_trait]
    impl McpTool<TestContext> for Shout {
        type Arguments = String;
        type Output = String;

        fn name(&self) -> &str {
            "shout"
        }

        fn description(&self) -> &str {
            "Shout the message"
        }

        async fn call(
            &self,
            _rqctx: &RequestContext<TestContext>,
            _caller: &Caller<VPermission>,
            arguments: String,
        ) -> Result<String, McpToolError> {
            Ok(arguments.to_uppercase())
        }
    }

    /// A tool is only served when its arguments are a JSON object, because clients call tools
    /// with an object.
    #[test]
    fn tool_arguments_must_be_objects() {
        assert!(matches!(
            McpToolServer::<TestContext>::new("test", "1.0.0").tool(Shout),
            Err(McpToolServerError::ArgumentsNotAnObject(name)) if name == "shout"
        ));
        assert!(
            McpToolServer::<TestContext>::new("test", "1.0.0")
                .tool(Echo)
                .is_ok()
        );
    }

    #[dropshot::endpoint { method = POST, path = "/mcp" }]
    async fn mcp(
        rqctx: RequestContext<TestContext>,
        body: UntypedBody,
    ) -> Result<McpResponse, HttpError> {
        mcp_op(&rqctx, body).await
    }

    #[derive(Deserialize, JsonSchema)]
    struct ItemPath {
        #[allow(dead_code)]
        name: String,
    }

    /// A REST endpoint whose path ends in a free form segment
    #[dropshot::endpoint { method = GET, path = "/items/{name}" }]
    async fn item(
        rqctx: RequestContext<TestContext>,
        _path: Path<ItemPath>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        rqctx.v_ctx().get_caller(&rqctx).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    /// Start a server whose user may call the MCP endpoint with a token
    async fn start_server() -> (HttpServer<TestContext>, String, String) {
        let user_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();

        let mut user_store = MockApiUserStore::new();
        user_store.expect_get().returning(move |_, _| {
            Ok(Some(ApiUserInfo {
                user: ApiUser {
                    id: user_id,
                    permissions: Permissions::new(),
                    groups: BTreeSet::new(),
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    deleted_at: None,
                    generation: 0,
                },
                email: None,
                providers: vec![],
            }))
        });
        let mut token_store = MockAccessTokenStore::new();
        token_store.expect_get().returning(move |_, _| {
            Ok(Some(AccessToken {
                id: token_id,
                user_id,
                revoked_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            }))
        });
        let mut storage = MockStorage::new();
        storage.api_user_store = Some(Arc::new(user_store));
        storage.access_token_store = Some(Arc::new(token_store));
        let mut group_store = MockAccessGroupStore::new();
        group_store.expect_list().returning(|_, _| Ok(vec![]));
        storage.access_group_store = Some(Arc::new(group_store));

        let mut v = mock_context(Arc::new(storage)).await;
        v.insert_mcp_oauth_provider(
            OAuthProviderName::Google,
            Box::new(|| {
                Box::new(GoogleOAuthProvider::new(
                    ResolvedOAuthConfig {
                        device: None,
                        web: None,
                        proxy_web: None,
                    },
                    "https://test_public_url".to_string(),
                    None,
                ))
            }),
            vec!["read".to_string()],
        );

        let token = |audience| {
            UserClaims::new(
                &v,
                Some(token_id),
                &user_id,
                &TypedUuid::new_v4(),
                Uuid::new_v4(),
                vec![],
                audience,
                Utc::now() + TimeDelta::try_seconds(300).unwrap(),
            )
        };
        let mcp_token = v.sign_jwt(&token(Audience::Mcp)).await.unwrap();
        let api_token = v.sign_jwt(&token(Audience::Api)).await.unwrap();

        let mut api = ApiDescription::new();
        api.register(mcp).unwrap();
        api.register(item).unwrap();
        let server = ServerBuilder::new(
            api,
            TestContext {
                v,
                mcp: McpToolServer::new("test", "1.0.0")
                    .tool(Echo)
                    .unwrap()
                    .tool(Measure)
                    .unwrap(),
            },
            slog::Logger::root(slog::Discard, slog::o!()),
        )
        .config(ConfigDropshot {
            bind_address: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .start()
        .unwrap();

        (server, mcp_token, api_token)
    }

    /// A REST endpoint only accepts tokens issued for the REST API, even when its path is written
    /// to resemble the MCP endpoint.
    #[tokio::test]
    async fn rest_endpoints_refuse_mcp_tokens() {
        let (server, mcp_token, api_token) = start_server().await;
        let client = reqwest::Client::new();

        for path in ["/items/..%2Fmcp", "/items/..%5Cmcp", "/items/mcp"] {
            let url = format!("http://{}{path}", server.local_addr());
            let response = client
                .get(&url)
                .bearer_auth(&mcp_token)
                .send()
                .await
                .unwrap();
            assert_eq!(401, response.status().as_u16(), "{path}");

            let response = client
                .get(&url)
                .bearer_auth(&api_token)
                .send()
                .await
                .unwrap();
            assert_eq!(204, response.status().as_u16(), "{path}");
        }
    }

    /// The MCP endpoint answers a token issued for it, and challenges every other request with
    /// the location of its metadata.
    #[tokio::test]
    async fn mcp_endpoint_requires_an_mcp_token() {
        let (server, mcp_token, api_token) = start_server().await;
        let url = format!("http://{}/mcp", server.local_addr());
        let client = reqwest::Client::new();
        let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

        let metadata = r#"resource_metadata="https://test_public_url/.well-known/oauth-protected-resource/mcp", scope="read""#;
        for (token, challenge) in [
            (None, format!("Bearer {metadata}")),
            (
                Some(format!("Bearer {api_token}")),
                format!(r#"Bearer error="invalid_token", {metadata}"#),
            ),
            (
                Some("Basic dXNlcjpwYXNz".to_string()),
                format!("Bearer {metadata}"),
            ),
        ] {
            let request = client.post(&url).json(&ping);
            let response = match token {
                Some(authorization) => request.header(AUTHORIZATION, authorization),
                None => request,
            }
            .send()
            .await
            .unwrap();
            assert_eq!(401, response.status().as_u16());
            assert_eq!(challenge, response.headers()[WWW_AUTHENTICATE]);
        }

        let response = client
            .post(&url)
            .bearer_auth(&mcp_token)
            .header("MCP-Protocol-Version", "2025-11-25")
            .json(&ping)
            .send()
            .await
            .unwrap();
        assert_eq!(200, response.status().as_u16());
        assert_eq!(
            json!({ "jsonrpc": "2.0", "id": 1, "result": {} }),
            response.json::<Value>().await.unwrap()
        );

        // Browsers are refused whatever origin they send, including the origin of the service
        for origin in [
            "https://elsewhere.example".to_string(),
            format!("http://{}", server.local_addr()),
        ] {
            let response = client
                .post(&url)
                .bearer_auth(&mcp_token)
                .header(ORIGIN, &origin)
                .json(&ping)
                .send()
                .await
                .unwrap();
            assert_eq!(403, response.status().as_u16(), "{origin}");
        }

        server.close().await.unwrap();
    }

    /// A client that starts with the initialize handshake can list and call tools.
    #[tokio::test]
    async fn handshake_clients_call_tools() {
        let (server, mcp_token, _) = start_server().await;
        let url = format!("http://{}/mcp", server.local_addr());
        let client = reqwest::Client::new();
        let send = async |message: Value| {
            let response = client
                .post(&url)
                .bearer_auth(&mcp_token)
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&message)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            (status, response.json::<Value>().await.ok())
        };

        let (status, initialized) = send(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0.0" } },
        }))
        .await;
        assert_eq!(200, status);
        assert_eq!(
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "test", "version": "1.0.0" },
            }),
            initialized.unwrap()["result"]
        );

        let (status, body) = send(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        }))
        .await;
        assert_eq!((202, None), (status, body));

        let (_, tools) = send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await;

        // A handshake client may carry its version in _meta as long as the header agrees
        let (status, listed) = send(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-06-18" } },
        }))
        .await;
        assert_eq!(200, status);
        assert!(listed.unwrap()["result"]["tools"].is_array());

        let (status, mismatched) = send(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list",
            "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-11-25" } },
        }))
        .await;
        assert_eq!(
            (400, json!(-32020)),
            (status, mismatched.unwrap()["error"]["code"].clone())
        );
        let tools = tools.unwrap()["result"]["tools"].clone();
        assert_eq!(
            (json!("echo"), None),
            (tools[0]["name"].clone(), tools[0].get("outputSchema"))
        );
        assert_eq!(
            (json!("measure"), json!("object")),
            (
                tools[1]["name"].clone(),
                tools[1]["outputSchema"]["type"].clone()
            )
        );

        let (_, called) = send(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "echo", "arguments": { "message": "hello" } },
        }))
        .await;
        assert_eq!(
            json!({ "content": [{ "type": "text", "text": "\"hello\"" }], "isError": false }),
            called.unwrap()["result"]
        );

        let (_, measured) = send(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "measure", "arguments": { "message": "hello" } },
        }))
        .await;
        assert_eq!(
            json!({
                "content": [{ "type": "text", "text": r#"{"length":5}"# }],
                "structuredContent": { "length": 5 },
                "isError": false,
            }),
            measured.unwrap()["result"]
        );

        server.close().await.unwrap();
    }

    /// A stateless client sends its protocol fields with every request, and its headers must
    /// agree with the body.
    #[tokio::test]
    async fn stateless_clients_call_tools() {
        let (server, mcp_token, _) = start_server().await;
        let url = format!("http://{}/mcp", server.local_addr());
        let client = reqwest::Client::new();
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        let send = async |method: &str, name: Option<&str>, params: Value| {
            let request = client
                .post(&url)
                .bearer_auth(&mcp_token)
                .header("MCP-Protocol-Version", "2026-07-28")
                .header("Mcp-Method", method)
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
            let response = match name {
                Some(name) => request.header("Mcp-Name", name),
                None => request,
            }
            .send()
            .await
            .unwrap();
            let status = response.status().as_u16();
            (status, response.json::<Value>().await.unwrap())
        };

        let (status, discovered) = send("server/discover", None, json!({ "_meta": meta })).await;
        assert_eq!(200, status);
        assert_eq!("complete", discovered["result"]["resultType"]);
        assert_eq!(
            json!(["2026-07-28"]),
            discovered["result"]["supportedVersions"]
        );
        assert_eq!(
            (json!(0), json!("public")),
            (
                discovered["result"]["ttlMs"].clone(),
                discovered["result"]["cacheScope"].clone()
            )
        );

        let call = json!({ "_meta": meta, "name": "echo", "arguments": { "message": "hello" } });
        let (status, called) = send("tools/call", Some("echo"), call.clone()).await;
        assert_eq!(200, status);
        assert_eq!(
            json!({
                "resultType": "complete",
                "content": [{ "type": "text", "text": "\"hello\"" }],
                "isError": false,
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": { "name": "test", "version": "1.0.0" },
                },
            }),
            called["result"]
        );

        let (status, mismatched) = send("tools/call", Some("other"), call).await;
        assert_eq!(
            (400, json!(-32020)),
            (status, mismatched["error"]["code"].clone())
        );

        let (status, unknown) = send(
            "tools/call",
            Some("missing"),
            json!({ "_meta": meta, "name": "missing", "arguments": {} }),
        )
        .await;
        assert_eq!(
            (400, json!(-32602)),
            (status, unknown["error"]["code"].clone())
        );

        // Arguments that are not an object break the tools/call schema, so they are a protocol
        // error rather than a tool error
        for arguments in [json!("hello"), json!(["hello"]), Value::Null] {
            let (status, malformed) = send(
                "tools/call",
                Some("echo"),
                json!({ "_meta": meta, "name": "echo", "arguments": arguments }),
            )
            .await;
            assert_eq!(
                (400, json!(-32602)),
                (status, malformed["error"]["code"].clone()),
                "{arguments}"
            );
        }

        // A known version that differs from the header is a mismatch rather than unsupported
        let (status, mismatched) = send(
            "tools/list",
            None,
            json!({ "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                "io.modelcontextprotocol/clientCapabilities": {},
            } }),
        )
        .await;
        assert_eq!(
            (400, json!(-32020)),
            (status, mismatched["error"]["code"].clone())
        );

        let (status, unsupported) = send(
            "tools/list",
            None,
            json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": "1900-01-01" } }),
        )
        .await;
        assert_eq!(
            (
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {
                        "code": -32022,
                        "message": "Unsupported protocol version",
                        "data": {
                            "supported": ["2026-07-28", "2025-11-25", "2025-06-18"],
                            "requested": "1900-01-01",
                        },
                    },
                })
            ),
            (status, unsupported)
        );

        server.close().await.unwrap();
    }

    /// Messages that are not valid JSON-RPC requests are rejected with the id of the request
    /// whenever the id can be read.
    #[tokio::test]
    async fn malformed_messages_are_rejected() {
        let (server, mcp_token, _) = start_server().await;
        let url = format!("http://{}/mcp", server.local_addr());
        let client = reqwest::Client::new();
        let send = async |version: Option<&str>, body: &str| {
            let request = client
                .post(&url)
                .bearer_auth(&mcp_token)
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string());
            let response = match version {
                Some(version) => request.header("MCP-Protocol-Version", version),
                None => request,
            }
            .send()
            .await
            .unwrap();
            let status = response.status().as_u16();
            let body = response.json::<Value>().await.unwrap();
            (
                status,
                body.get("id").cloned(),
                body["error"]["code"].clone(),
            )
        };

        assert_eq!((400, None, json!(-32700)), send(None, "{").await);
        assert_eq!(
            (400, None, json!(-32600)),
            send(None, r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#).await
        );
        assert_eq!(
            (400, None, json!(-32600)),
            send(None, r#"{"jsonrpc":"2.0","id":null,"method":"tools/list"}"#).await
        );
        assert_eq!(
            (400, Some(json!(7)), json!(-32600)),
            send(None, r#"{"jsonrpc":"2.0","id":7}"#).await
        );
        assert_eq!(
            (400, Some(json!(9)), json!(-32600)),
            send(None, r#"{"jsonrpc":"1.0","id":9,"method":"tools/list"}"#).await
        );
        assert_eq!((400, None, json!(-32600)), send(None, "{}").await);
        for params in ["5", "null", "[]"] {
            assert_eq!(
                (400, Some(json!(11)), json!(-32600)),
                send(
                    Some("2025-11-25"),
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{params}}}"#
                    )
                )
                .await,
                "{params}"
            );
        }
        assert_eq!(
            (400, None, json!(-32022)),
            send(
                Some("1900-01-01"),
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .await
        );
        assert_eq!(
            (400, Some(json!(10)), json!(-32020)),
            send(None, r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#).await
        );
        assert_eq!(
            (400, None, json!(-32600)),
            send(None, r#"{"jsonrpc":"2.0","result":{}}"#).await
        );
        assert_eq!(
            (400, Some(json!(8)), json!(-32602)),
            send(
                Some("2026-07-28"),
                r#"{"jsonrpc":"2.0","id":8,"method":"tools/list"}"#
            )
            .await
        );

        server.close().await.unwrap();
    }

    /// A client that asks for a revision without a handshake that the server no longer speaks is
    /// offered the latest handshake revision.
    #[tokio::test]
    async fn handshakes_negotiate_a_supported_version() {
        let (server, mcp_token, _) = start_server().await;
        let response = reqwest::Client::new()
            .post(format!("http://{}/mcp", server.local_addr()))
            .bearer_auth(&mcp_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0.0" } },
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(
            "2025-11-25",
            response.json::<Value>().await.unwrap()["result"]["protocolVersion"]
        );

        // The protocol version, capabilities and client info of an initialize request are
        // required
        for params in [
            json!({ "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0.0" } }),
            json!({ "protocolVersion": "2025-11-25", "clientInfo": { "name": "test", "version": "1.0.0" } }),
            json!({ "protocolVersion": "2025-11-25", "capabilities": {} }),
            json!({ "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "test" } }),
        ] {
            let response = reqwest::Client::new()
                .post(format!("http://{}/mcp", server.local_addr()))
                .bearer_auth(&mcp_token)
                .json(
                    &json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": params }),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(
                json!(-32602),
                response.json::<Value>().await.unwrap()["error"]["code"],
                "{params}"
            );
        }

        server.close().await.unwrap();
    }

    /// The protected resource metadata names the MCP endpoint, the service as its
    /// authorization server and the scopes that MCP tokens may hold.
    #[tokio::test]
    async fn protected_resource_metadata_describes_the_mcp_endpoint() {
        let mut ctx = mock_context(Arc::new(MockStorage::new())).await;
        ctx.insert_mcp_oauth_provider(
            OAuthProviderName::Google,
            Box::new(|| {
                Box::new(GoogleOAuthProvider::new(
                    ResolvedOAuthConfig {
                        device: None,
                        web: None,
                        proxy_web: None,
                    },
                    "https://test_public_url".to_string(),
                    None,
                ))
            }),
            vec!["read".to_string(), "write".to_string()],
        );

        assert_eq!(
            json!({
                "resource": "https://test_public_url/mcp",
                "authorization_servers": ["https://test_public_url"],
                "scopes_supported": ["read", "write"],
                "bearer_methods_supported": ["header"],
            }),
            serde_json::to_value(ProtectedResourceMetadata::new(&ctx)).unwrap()
        );
    }
}
