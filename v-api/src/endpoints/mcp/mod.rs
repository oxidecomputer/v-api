// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{HttpError, HttpResponseOk, HttpResponseTemporaryRedirect, RequestContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::instrument;
use v_model::permissions::PermissionStorage;

use crate::{
    context::ApiContext,
    endpoints::login::oauth::{
        OAuthProviderName,
        flow::{
            DEVICE_CODE_GRANT_TYPE,
            code::{AuthorizationQuery, authz_code_redirect},
            error::OAuthErrorResponse,
        },
    },
    permissions::VAppPermission,
    util::response::not_found,
};

/// The metadata of the OAuth authorization server as defined by RFC 8414. It describes the
/// endpoints that are shared by every login provider.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct AuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    jwks_uri: String,
    token_endpoint: String,
    response_types_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    code_challenge_methods_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    token_endpoint_auth_signing_alg_values_supported: Vec<String>,
}

impl AuthorizationServerMetadata {
    fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/oauth/authorize"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            token_endpoint: format!("{issuer}/oauth/token"),
            response_types_supported: vec!["code".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "client_credentials".to_string(),
                DEVICE_CODE_GRANT_TYPE.to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            // A public client is the PKCE client that a provider is configured with, and it
            // authenticates with no secret
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "private_key_jwt".to_string(),
                "none".to_string(),
            ],
            token_endpoint_auth_signing_alg_values_supported: vec!["ES384".to_string()],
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
    mcp_provider(ctx.mcp_provider())
        .map(|_| HttpResponseOk(AuthorizationServerMetadata::new(ctx.public_url())))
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AuthorizationServerMetadata, mcp_provider};
    use crate::endpoints::login::oauth::OAuthProviderName;

    /// The metadata uses the field names of RFC 8414 and places every endpoint under the issuer.
    #[test]
    fn authorization_server_metadata_describes_shared_endpoints() {
        let metadata = AuthorizationServerMetadata::new("https://api.example.com");

        assert_eq!(
            serde_json::to_value(metadata).unwrap(),
            json!({
                "issuer": "https://api.example.com",
                "authorization_endpoint": "https://api.example.com/oauth/authorize",
                "jwks_uri": "https://api.example.com/.well-known/jwks.json",
                "token_endpoint": "https://api.example.com/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": [
                    "authorization_code",
                    "client_credentials",
                    "urn:ietf:params:oauth:grant-type:device_code",
                ],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                    "private_key_jwt",
                    "none",
                ],
                "token_endpoint_auth_signing_alg_values_supported": ["ES384"],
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
}
