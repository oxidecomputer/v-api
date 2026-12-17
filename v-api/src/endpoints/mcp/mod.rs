// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{HttpError, HttpResponseOk, RequestContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::instrument;
use v_model::permissions::PermissionStorage;

use crate::{context::ApiContext, permissions::VAppPermission};

/// The metadata of the OAuth authorization server as defined by RFC 8414. It describes only the
/// endpoints that are shared by every login provider.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct AuthorizationServerMetadata {
    issuer: String,
    jwks_uri: String,
    token_endpoint: String,
    response_types_supported: Vec<String>,
    grant_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
    token_endpoint_auth_signing_alg_values_supported: Vec<String>,
}

impl AuthorizationServerMetadata {
    fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            token_endpoint: format!("{issuer}/oauth/token"),
            // There is not yet an authorization endpoint that is shared by every provider
            response_types_supported: vec![],
            grant_types_supported: vec!["client_credentials".to_string()],
            token_endpoint_auth_methods_supported: vec!["private_key_jwt".to_string()],
            token_endpoint_auth_signing_alg_values_supported: vec!["ES384".to_string()],
        }
    }
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn oauth_authorization_server_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
) -> Result<HttpResponseOk<AuthorizationServerMetadata>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    Ok(HttpResponseOk(AuthorizationServerMetadata::new(
        rqctx.v_ctx().public_url(),
    )))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::AuthorizationServerMetadata;

    /// The metadata uses the field names of RFC 8414 and places every endpoint under the issuer.
    #[test]
    fn authorization_server_metadata_describes_shared_endpoints() {
        let metadata = AuthorizationServerMetadata::new("https://api.example.com");

        assert_eq!(
            serde_json::to_value(metadata).unwrap(),
            json!({
                "issuer": "https://api.example.com",
                "jwks_uri": "https://api.example.com/.well-known/jwks.json",
                "token_endpoint": "https://api.example.com/oauth/token",
                "response_types_supported": [],
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "token_endpoint_auth_signing_alg_values_supported": ["ES384"],
            })
        );
    }
}
