// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::{HttpResponseHeaders, HttpResponseOk, Query, RequestContext};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::instrument;
use v_model::{LoginAttempt, permissions::PermissionStorage};

use super::{
    OAuthProvider,
    client_auth::{ClientAuthenticated, ClientCredentials},
    client_credentials::{ClientCredentialsGrant, ClientCredentialsRequest},
    code::{AuthorizationCodeGrant, AuthorizationCodeRequest, OAuthAuthzCodeExchangeQuery},
    device_token::{DeviceClient, DeviceCodeGrant, DeviceCodeRequest},
    error::{OAuthErrorCode, OAuthErrorResponse},
    token_response,
};
use crate::{
    context::{ApiContext, VContext, login::LoginAttemptCode},
    endpoints::login::oauth::OAuthProviderName,
    error::ApiError,
    permissions::VAppPermission,
    response::internal_error,
};

/// A token request (RFC 6749 §3.2) for any of the supported grants. The grant type decides which
/// other fields the request carries.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(tag = "grant_type")]
pub enum TokenRequest {
    #[serde(rename = "authorization_code")]
    AuthorizationCode(AuthorizationCodeRequest),
    #[serde(rename = "client_credentials")]
    ClientCredentials(ClientCredentialsRequest),
    #[serde(rename = "urn:ietf:params:oauth:grant-type:device_code")]
    DeviceCode(DeviceCodeRequest),
    /// Every other grant type is refused with unsupported_grant_type.
    #[serde(other)]
    #[schemars(skip)]
    Unsupported,
}

/// A successful token response (RFC 6749 §5.1)
#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct AccessTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    /// The scope granted to the access token. The scope is omitted when the token holds no
    /// permissions.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// The access token issued by the upstream identity provider. It is only returned from an
    /// authorization code exchange that requested it by a user who holds the
    /// `RetrieveRemoteAccessToken` permission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idp_token: Option<String>,
    /// The refresh token issued by the upstream identity provider. It is returned under the same
    /// conditions as `idp_token` and only when the provider issued one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idp_refresh_token: Option<String>,
}

/// A grant of one of the supported grant types along with the credentials of its client
pub(crate) enum TokenGrant {
    AuthorizationCode(AuthorizationCodeGrant),
    ClientCredentials(ClientCredentialsGrant),
    DeviceCode(DeviceCodeGrant),
}

impl TokenGrant {
    /// Get the grant of a token request for the client that sent it
    fn new(
        public_url: &str,
        request: TokenRequest,
        credentials: Option<ClientCredentials>,
        request_idp_token: bool,
    ) -> Result<Self, OAuthErrorResponse> {
        match request {
            TokenRequest::AuthorizationCode(request) => Ok(Self::AuthorizationCode(
                request.grant(credentials.try_into()?, request_idp_token),
            )),
            TokenRequest::ClientCredentials(request) => Ok(Self::ClientCredentials(
                request.grant(public_url, credentials.try_into()?)?,
            )),
            TokenRequest::DeviceCode(request) => Ok(Self::DeviceCode(
                request.grant(public_url, DeviceClient::try_from(credentials)?)?,
            )),
            TokenRequest::Unsupported => Err(OAuthErrorResponse::new(
                OAuthErrorCode::UnsupportedGrantType,
                None,
            )),
        }
    }

    /// Exchange the grant for an access token. A grant that was sent to the endpoint of a provider
    /// must have been issued by a login with that provider.
    pub(crate) async fn exchange<T>(
        self,
        ctx: &VContext<T>,
        endpoint_provider: Option<&OAuthProviderName>,
    ) -> Result<AccessTokenResponse, OAuthErrorResponse>
    where
        T: VAppPermission + PermissionStorage,
    {
        match self {
            Self::AuthorizationCode(grant) => {
                let (provider, attempt) =
                    provider_attempt(ctx, grant.login_attempt_code(), endpoint_provider).await?;
                grant.exchange(ctx, &*provider, attempt).await
            }
            Self::DeviceCode(grant) => {
                let (provider, attempt) =
                    provider_attempt(ctx, grant.login_attempt_code(), endpoint_provider).await?;
                grant.exchange(ctx, &*provider, attempt).await
            }
            Self::ClientCredentials(grant) => grant.exchange(ctx).await,
        }
    }
}

/// Get the active login attempt that the code was issued for
async fn login_attempt<T>(
    ctx: &VContext<T>,
    code: LoginAttemptCode<'_>,
) -> Result<LoginAttempt, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    ctx.login
        .get_login_attempt_for_code(&code)
        .await
        .map_err(|err| {
            tracing::error!(?err, "Failed to look up login attempt");
            internal_error("Failed to look up login attempt")
        })?
        .ok_or_else(|| {
            OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                match code {
                    LoginAttemptCode::AuthorizationCode(_) => None,
                    LoginAttemptCode::DeviceCode { .. } => Some("Unknown device code or client id"),
                },
            )
        })
}

/// Get the active login attempt that the code was issued for along with the provider it was started
/// with. When the code was sent to the endpoint of a provider the attempt must have been started
/// with that provider.
async fn provider_attempt<T>(
    ctx: &VContext<T>,
    code: LoginAttemptCode<'_>,
    endpoint_provider: Option<&OAuthProviderName>,
) -> Result<(Box<dyn OAuthProvider + Send + Sync>, LoginAttempt), OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let attempt = login_attempt(ctx, code).await?;
    let name = match (
        attempt.provider.parse::<OAuthProviderName>(),
        endpoint_provider,
    ) {
        (Ok(name), Some(endpoint_provider)) if name != *endpoint_provider => Err(
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Provider mismatch")),
        ),
        (Ok(name), _) => Ok(name),
        (Err(err), _) => {
            tracing::error!(?err, "Login attempt names an unknown provider");
            Err(OAuthErrorResponse::new(OAuthErrorCode::ServerError, None))
        }
    }?;
    let provider = ctx
        .get_oauth_provider(&name)
        .await
        .map_err(ApiError::OAuth)?;

    Ok((provider, attempt))
}

/// Issue an access token for any of the supported grants
#[instrument(skip(rqctx, body), err(Debug))]
pub async fn token_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    query: Query<OAuthAuthzCodeExchangeQuery>,
    body: ClientAuthenticated<TokenRequest, Option<ClientCredentials>>,
) -> Result<HttpResponseHeaders<HttpResponseOk<AccessTokenResponse>>, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let grant = TokenGrant::new(
        rqctx.v_ctx().public_url(),
        body.body,
        body.credentials,
        query.into_inner().request_idp_token,
    )?;
    let response = grant.exchange(rqctx.v_ctx(), None).await?;

    Ok(token_response(HttpResponseOk(response)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use newtype_uuid::TypedUuid;
    use v_model::{LoginAttempt, LoginAttemptState, OAuthClientId, storage::MockLoginAttemptStore};

    use super::{AccessTokenResponse, TokenRequest, login_attempt, provider_attempt};
    use crate::endpoints::login::oauth::flow::client_auth::decode_form;
    use crate::{
        context::{
            login::LoginAttemptCode,
            test_mocks::{MockStorage, mock_context},
        },
        endpoints::login::oauth::{OAuthProviderName, flow::error::OAuthErrorCode},
    };

    fn decode(
        body: &str,
    ) -> Result<(Option<TypedUuid<OAuthClientId>>, TokenRequest), serde_urlencoded::de::Error> {
        decode_form(body)
    }

    /// A token that holds no permissions is answered without a scope (RFC 6749 §3.3).
    #[test]
    fn empty_scopes_are_omitted() {
        let response = AccessTokenResponse {
            access_token: "token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 60,
            scope: String::new(),
            idp_token: None,
            idp_refresh_token: None,
        };

        assert_eq!(None, serde_json::to_value(&response).unwrap().get("scope"));
    }

    /// Parameters that are sent without a value are read as omitted.
    #[test]
    fn parameters_without_a_value_are_omitted() {
        assert!(matches!(
            decode(
                "grant_type=authorization_code&code=c&code_verifier=v&redirect_uri=https%3A%2F%2Fclient&client_id=&resource="
            ),
            Ok((None, TokenRequest::AuthorizationCode(grant))) if grant.resource.is_none()
        ));
    }

    /// Each grant type selects its own request, and every other grant type is unsupported.
    #[test]
    fn grant_type_selects_the_request() {
        let client_id = TypedUuid::new_v4();

        assert!(matches!(
            decode(&format!(
                "grant_type=authorization_code&code=c&code_verifier=v&redirect_uri=https%3A%2F%2Fclient&client_id={client_id}"
            )),
            Ok((id, TokenRequest::AuthorizationCode(grant)))
                if grant.code == "c" && id == Some(client_id)
        ));
        assert!(matches!(
            decode("grant_type=client_credentials&scope=a+b&client_assertion=x"),
            Ok((_, TokenRequest::ClientCredentials(body)))
                if body.scope.as_deref() == Some("a b")
        ));
        assert!(matches!(
            decode(&format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=d&client_id={client_id}"
            )),
            Ok((id, TokenRequest::DeviceCode(request)))
                if request.device_code == "d" && id == Some(client_id)
        ));
        assert!(matches!(
            decode("grant_type=password&username=u&password=p"),
            Ok((_, TokenRequest::Unsupported))
        ));
    }

    /// An authorization code request may omit its redirect URI (OAuth 2.1 §10.2).
    #[test]
    fn code_requests_may_omit_the_redirect_uri() {
        assert!(matches!(
            decode("grant_type=authorization_code&code=c&code_verifier=v"),
            Ok((None, TokenRequest::AuthorizationCode(grant))) if grant.redirect_uri.is_none()
        ));
    }

    /// A request that lacks a field its grant requires, or that has no grant type, is malformed.
    #[test]
    fn requests_missing_required_fields_are_malformed() {
        assert!(decode("grant_type=authorization_code&code=c&redirect_uri=r").is_err());
        assert!(
            decode("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code").is_err()
        );
        assert!(decode("scope=a").is_err());
    }

    /// A response without upstream tokens is serialized exactly as client credentials responses
    /// were before the token endpoint accepted other grants.
    #[test]
    fn responses_without_upstream_tokens_omit_them() {
        let response = AccessTokenResponse {
            access_token: "token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 3600,
            scope: "full".to_string(),
            idp_token: None,
            idp_refresh_token: None,
        };

        assert_eq!(
            serde_json::json!({
                "access_token": "token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "full",
            }),
            serde_json::to_value(response).unwrap()
        );
    }

    fn attempt(provider: &str, code: &str) -> LoginAttempt {
        LoginAttempt {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::RemoteAuthenticated,
            client_id: TypedUuid::new_v4(),
            redirect_uri: None,
            state: None,
            pkce_challenge: None,
            pkce_challenge_method: None,
            authz_code: Some(code.to_string()),
            expires_at: None,
            error: None,
            provider: provider.to_string(),
            provider_pkce_verifier: None,
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        }
    }

    /// A code is exchanged through the provider that its login attempt was started with. A code
    /// sent to the endpoint of another provider is refused, a code without an attempt is an
    /// invalid grant, and an attempt that names an unknown provider is a server error.
    #[tokio::test]
    async fn codes_are_exchanged_through_their_attempt_provider() {
        let mut store = MockLoginAttemptStore::new();
        store.expect_list().returning(|filter, _| {
            Ok(match filter.authz_code.as_deref() {
                Some([code]) if code == "zendesk-code" => vec![attempt("zendesk", code)],
                Some([code]) if code == "unnamed-provider-code" => vec![attempt("unnamed", code)],
                _ => vec![],
            })
        });
        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(store));
        let ctx = mock_context(Arc::new(storage)).await;

        let (provider, found) = provider_attempt(
            &ctx,
            LoginAttemptCode::AuthorizationCode("zendesk-code"),
            None,
        )
        .await
        .unwrap();
        assert_eq!(OAuthProviderName::Zendesk, provider.name());
        assert_eq!(Some("zendesk-code"), found.authz_code.as_deref());

        let (provider, _) = provider_attempt(
            &ctx,
            LoginAttemptCode::AuthorizationCode("zendesk-code"),
            Some(&OAuthProviderName::Zendesk),
        )
        .await
        .unwrap();
        assert_eq!(OAuthProviderName::Zendesk, provider.name());

        let mismatch = provider_attempt(
            &ctx,
            LoginAttemptCode::AuthorizationCode("zendesk-code"),
            Some(&OAuthProviderName::Google),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(OAuthErrorCode::InvalidGrant, mismatch.error);
        assert_eq!(
            Some("Provider mismatch".to_string()),
            mismatch.error_description
        );

        let unknown = provider_attempt(
            &ctx,
            LoginAttemptCode::AuthorizationCode("unknown-code"),
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(OAuthErrorCode::InvalidGrant, unknown.error);

        let unnamed = provider_attempt(
            &ctx,
            LoginAttemptCode::AuthorizationCode("unnamed-provider-code"),
            None,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(OAuthErrorCode::ServerError, unnamed.error);
    }

    /// Each kind of code finds its attempt by its own fields. A device code is only found together
    /// with the client that started the login.
    #[tokio::test]
    async fn codes_find_their_attempts_by_their_own_fields() {
        let device_client = TypedUuid::new_v4();
        let mut store = MockLoginAttemptStore::new();
        store.expect_list().returning(move |filter, _| {
            Ok(
                match (
                    filter.attempt_state.as_deref(),
                    filter.authz_code.as_deref(),
                    filter.device_code.as_deref(),
                    filter.client_id.as_deref(),
                ) {
                    (Some([LoginAttemptState::RemoteAuthenticated]), Some([code]), None, None) => {
                        vec![attempt("google", code)]
                    }
                    (Some([LoginAttemptState::New]), None, Some(_), Some([client]))
                        if *client == device_client =>
                    {
                        vec![attempt("google", "")]
                    }
                    _ => vec![],
                },
            )
        });
        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(store));
        let ctx = mock_context(Arc::new(storage)).await;

        assert!(
            login_attempt(&ctx, LoginAttemptCode::AuthorizationCode("code"))
                .await
                .is_ok()
        );
        assert!(
            login_attempt(
                &ctx,
                LoginAttemptCode::DeviceCode {
                    device_code: "device-code",
                    client_id: device_client,
                },
            )
            .await
            .is_ok()
        );

        let other_client = login_attempt(
            &ctx,
            LoginAttemptCode::DeviceCode {
                device_code: "device-code",
                client_id: TypedUuid::new_v4(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidGrant, other_client.error);
        assert_eq!(
            Some("Unknown device code or client id".to_string()),
            other_client.error_description
        );
    }
}
