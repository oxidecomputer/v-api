// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{TimeDelta, Utc};
use dropshot::{
    Body, HttpError, HttpResponseHeaders, HttpResponseOk, Method, Path, RequestContext, TypedBody,
};
use http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use hyper::body::Bytes;
use newtype_uuid::TypedUuid;
use oauth2::{
    CsrfToken, EmptyExtraTokenFields, StandardTokenResponse, TokenResponse, basic::BasicTokenType,
};
use schemars::JsonSchema;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use std::ops::Add;
use tap::TapFallible;
use tracing::instrument;
use url::Url;
use v_model::{
    LoginAttempt, NewLoginAttempt, OAuthClientId, permissions::PermissionStorage,
    schema_ext::LoginAttemptState,
};

use super::super::OAuthProviderNameParam;
use super::client_auth::{ClientAuthenticated, ClientCredentials};
use super::token::{AccessTokenResponse, TokenGrant};
use crate::authn::audience::Audience;
use crate::context::login::LoginAttemptCode;
use crate::endpoints::login::UserInfoProvider;
use crate::{
    context::{ApiContext, VContext},
    endpoints::login::{LoginError, oauth::OAuthProvider},
    error::ApiError,
    permissions::VAppPermission,
    response::internal_error,
    util::response::bad_request,
};

use super::{
    DEVICE_CODE_GRANT_TYPE, Issuance, OAuthAuthzCodeExchangeResponse, UpstreamTokens,
    complete_exchange,
    error::{OAuthErrorCode, OAuthErrorResponse},
    requested_scope, revoke_upstream_tokens, token_response,
};
use crate::endpoints::login::oauth::OAuthProviderDeviceInfo;

/// Get the device flow of a provider for the client
fn device_flow(
    device_info: Option<&OAuthProviderDeviceInfo>,
    client_id: TypedUuid<OAuthClientId>,
) -> Result<&OAuthProviderDeviceInfo, OAuthErrorResponse> {
    match device_info {
        Some(device_info) if device_info.client_id == client_id => Ok(device_info),
        Some(_) => Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidClient,
            Some("client_id is not the provider's device client"),
        )),
        None => Err(bad_request("Provider does not support device code flow").into()),
    }
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn get_device_provider_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
) -> Result<dropshot::HttpResponseOk<OAuthProviderDeviceInfo>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let path = path.into_inner();

    let provider = rqctx
        .v_ctx()
        .get_oauth_provider(&path.provider)
        .await
        .map_err(ApiError::OAuth)?;

    Ok(dropshot::HttpResponseOk(
        provider
            .device_code_flow_info()
            .cloned()
            .ok_or_else(|| bad_request("Provider does not support device clients"))?,
    ))
}

/// Request body for initiating a device authorization flow. The client sends its
/// `client_id` and an optional `scope`. The API server proxies the device
/// authorization request to the upstream provider and tracks it as a login attempt.
#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct DeviceAuthorizationRequest {
    pub client_id: TypedUuid<OAuthClientId>,
    pub scope: Option<String>,
}

/// Subset of the upstream device authorization response that we forward to the
/// client (RFC 8628 §3.2).
#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct DeviceAuthorizationResponse {
    /// The device verification code (opaque to the end-user).
    pub device_code: String,
    /// The end-user verification code displayed to the user.
    pub user_code: String,
    /// The end-user verification URI on the authorization server.
    #[serde(alias = "verification_url")]
    pub verification_uri: Url,
    /// Optional verification URI that includes the user_code.
    #[serde(default)]
    pub verification_uri_complete: Option<Url>,
    /// Lifetime in seconds of the device_code and user_code.
    #[serde(default)]
    pub expires_in: Option<u32>,
    /// Minimum polling interval in seconds (default 5 per RFC 8628 §3.5).
    #[serde(default)]
    pub interval: Option<u32>,
}

/// Body sent to the upstream provider's device authorization endpoint.
#[derive(Debug, Serialize)]
struct UpstreamDeviceAuthzRequest {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
}

/// Initiate a device authorization flow by proxying the request to the upstream
/// OAuth provider. On success a `LoginAttempt` is created (state = New) and the
/// upstream device authorization response is returned to the caller.
#[instrument(skip(rqctx, body), err(Debug))]
pub async fn device_authz_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
    body: TypedBody<DeviceAuthorizationRequest>,
) -> Result<Response<Body>, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let path = path.into_inner();
    let body = body.into_inner();

    let provider = ctx
        .get_oauth_provider(&path.provider)
        .await
        .map_err(ApiError::OAuth)?;

    let device_info = device_flow(provider.device_code_flow_info(), body.client_id)?;

    // The device client must also be a registered client. In the future we may tie maximum
    // scopes to a client as well
    let registered_client = ctx
        .oauth
        .get_oauth_client(&ctx.builtin_registration_user(), &device_info.client_id)
        .await
        .map_err(|_| {
            OAuthErrorResponse::new(OAuthErrorCode::InvalidClient, Some("Unknown client id"))
        })?;

    // An omitted scope means no permissions
    let scope = requested_scope::<T>(body.scope.as_deref())?;

    // Proxy the device authorization request to the upstream provider
    let client = reqwest::Client::new();
    let upstream_request = UpstreamDeviceAuthzRequest {
        client_id: device_info.remote.client_id.clone(),
        scope: Some(provider.default_scopes().join(" ")),
    };

    tracing::trace!(
        ?upstream_request,
        "Sending device authorization request to upstream provider"
    );

    let response = client
        .request(Method::POST, &device_info.remote.device_code_endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(serde_urlencoded::to_string(&upstream_request).unwrap())
        .send()
        .await
        .tap_err(|err| tracing::error!(?err, "Device authorization request failed"))
        .map_err(internal_error)?;

    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.bytes().await.map_err(internal_error)?;

    if !status.is_success() {
        tracing::debug!(
            provider = ?path.provider,
            ?status,
            "Upstream device authorization returned error"
        );
        return Ok(proxy_upstream_response(bytes, headers, status));
    }

    // Parse the upstream device authorization response
    let device_authz: DeviceAuthorizationResponse =
        serde_json::from_slice(&bytes).map_err(|err| {
            let body = String::from_utf8_lossy(&bytes);
            tracing::error!(
                ?err,
                ?body,
                "Failed to parse upstream device authorization response"
            );
            internal_error("Failed to parse upstream device authorization response")
        })?;

    // Create a LoginAttempt to track this device flow. Device flow has no
    // redirect_uri — the token is returned directly via the exchange endpoint.
    let mut attempt = NewLoginAttempt::new(
        provider.name().to_string(),
        registered_client.id,
        None,
        scope,
        DEVICE_CODE_GRANT_TYPE.to_string(),
    )
    .map_err(|err| {
        tracing::error!(?err, "Failed to construct login attempt");
        internal_error("Failed to construct login attempt")
    })?;

    // Set expiration from upstream response or default to 10 minutes
    let expires_in_secs = device_authz.expires_in.unwrap_or(600);
    attempt.expires_at =
        Some(Utc::now().add(TimeDelta::try_seconds(expires_in_secs as i64).unwrap()));

    // Store the upstream device_code privately — the caller never sees this.
    attempt.provider_device_code = Some(device_authz.device_code.clone());

    // Generate a v-api opaque device code that the caller will use to poll the
    // exchange endpoint.
    let vapi_device_code = CsrfToken::new_random().secret().to_string();
    attempt.device_code = Some(vapi_device_code.clone());

    let attempt = ctx
        .login
        .create_login_attempt(attempt)
        .await
        .map_err(|err| {
            tracing::error!(?err, "Failed to store login attempt");
            internal_error("Failed to store login attempt")
        })?;

    tracing::info!(?attempt.id, "Created device flow login attempt");

    // Return the response to the client, replacing the upstream device_code with
    // our v-api-issued code. The user_code and verification_uri are passed through
    // so the end-user can complete the browser-based authorization.
    let client_response = DeviceAuthorizationResponse {
        device_code: vapi_device_code,
        user_code: device_authz.user_code,
        verification_uri: device_authz.verification_uri,
        verification_uri_complete: device_authz.verification_uri_complete,
        expires_in: device_authz.expires_in,
        interval: device_authz.interval,
    };

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::to_vec(&client_response).unwrap().into())?)
}

/// A provider device token exchange request without its client id
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeviceTokenExchangeRequest {
    pub device_code: String,
    pub grant_type: String,
    /// A resource indicator (RFC 8707 §2). Device tokens are only issued for
    /// the REST API, so any other resource is refused.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub resource: Option<String>,
}

/// Body sent to the upstream provider's token endpoint during device code exchange.
#[derive(Serialize)]
struct UpstreamDeviceTokenRequest {
    client_id: String,
    device_code: String,
    grant_type: String,
    client_secret: String,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct ProxyTokenError {
    error: UpstreamErrorCode,
    error_description: Option<String>,
    error_uri: Option<String>,
}

/// The error code of an upstream answer to a device token request
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, Serialize)]
#[serde(rename_all = "snake_case")]
enum UpstreamErrorCode {
    AuthorizationPending,
    SlowDown,
    AccessDenied,
    ExpiredToken,
    InvalidGrant,
    InvalidClient,
    InvalidRequest,
    InvalidScope,
    UnauthorizedClient,
    UnsupportedGrantType,
    #[serde(other)]
    Unrecognized,
}

impl UpstreamErrorCode {
    /// Get the error that the client of a device token request is answered with. The codes of
    /// RFC 8628 §3.5 describe the device grant and are passed on. The other codes of RFC 6749
    /// §5.2 describe a fault in the request that the service made upstream. They are answered as
    /// a server error.
    /// A code that is specific to the provider is taken to reject the device code.
    fn client_error(self) -> OAuthErrorCode {
        match self {
            Self::AuthorizationPending => OAuthErrorCode::AuthorizationPending,
            Self::SlowDown => OAuthErrorCode::SlowDown,
            Self::AccessDenied => OAuthErrorCode::AccessDenied,
            Self::ExpiredToken => OAuthErrorCode::ExpiredToken,
            Self::InvalidGrant | Self::Unrecognized => OAuthErrorCode::InvalidGrant,
            Self::InvalidClient
            | Self::InvalidRequest
            | Self::InvalidScope
            | Self::UnauthorizedClient
            | Self::UnsupportedGrantType => OAuthErrorCode::ServerError,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct ProxyTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<i64>,
    pub refresh_token: Option<String>,
    pub scopes: Option<Vec<String>>,
}

/// Exchange a device code for an access token
#[instrument(skip(rqctx, body), err(Debug))]
pub async fn exchange_device_token_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
    body: ClientAuthenticated<DeviceTokenExchangeRequest, DeviceClient>,
) -> Result<HttpResponseHeaders<HttpResponseOk<OAuthAuthzCodeExchangeResponse>>, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let grant = DeviceCodeRequest::try_from(body.body)?
        .grant(rqctx.v_ctx().public_url(), body.credentials)?;
    let response = TokenGrant::DeviceCode(grant)
        .exchange(rqctx.v_ctx(), Some(&path.into_inner().provider))
        .await?;

    Ok(token_response(HttpResponseOk(response.into())))
}

/// A device code grant along with the client that presents it
#[derive(Debug)]
pub struct DeviceCodeGrant {
    client_id: TypedUuid<OAuthClientId>,
    device_code: String,
}

/// A device code token request (RFC 8628 §3.4) without its grant type or client id
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeviceCodeRequest {
    pub device_code: String,
    /// A resource indicator (RFC 8707 §2). Device tokens are only issued for
    /// the REST API, so any other resource is refused.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub resource: Option<String>,
}

/// The client id that a device client sends as its only credential
pub struct DeviceClient {
    client_id: TypedUuid<OAuthClientId>,
}

impl TryFrom<Option<ClientCredentials>> for DeviceClient {
    type Error = OAuthErrorResponse;

    fn try_from(credentials: Option<ClientCredentials>) -> Result<Self, Self::Error> {
        match credentials {
            Some(ClientCredentials::Public(client)) => Ok(Self {
                client_id: client.client_id(),
            }),
            Some(credentials) => {
                Err(credentials.refuse("Device clients must send only their client_id"))
            }
            None => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidClient,
                Some("Missing client_id"),
            )),
        }
    }
}

impl DeviceCodeRequest {
    /// Get the grant of the request for the device client that sent it
    pub(crate) fn grant(
        self,
        public_url: &str,
        client: DeviceClient,
    ) -> Result<DeviceCodeGrant, OAuthErrorResponse> {
        match Audience::for_resource(public_url, self.resource.as_deref()) {
            Some(Audience::Api) => Ok(DeviceCodeGrant {
                client_id: client.client_id,
                device_code: self.device_code,
            }),
            _ => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidTarget,
                Some("Device tokens are only issued for the REST API"),
            )),
        }
    }
}

impl TryFrom<DeviceTokenExchangeRequest> for DeviceCodeRequest {
    type Error = OAuthErrorResponse;

    /// Convert a provider device exchange request into a device code request
    fn try_from(request: DeviceTokenExchangeRequest) -> Result<Self, Self::Error> {
        if request.grant_type == DEVICE_CODE_GRANT_TYPE {
            Ok(Self {
                device_code: request.device_code,
                resource: request.resource,
            })
        } else {
            Err(OAuthErrorResponse::new(
                OAuthErrorCode::UnsupportedGrantType,
                Some("grant_type must be urn:ietf:params:oauth:grant-type:device_code"),
            ))
        }
    }
}

impl DeviceCodeGrant {
    /// Get the code that identifies the login attempt of this grant
    pub(crate) fn login_attempt_code(&self) -> LoginAttemptCode<'_> {
        LoginAttemptCode::DeviceCode {
            device_code: &self.device_code,
            client_id: self.client_id,
        }
    }

    /// Exchange the login attempt of this grant for an access token through the provider
    pub(crate) async fn exchange<T>(
        self,
        ctx: &VContext<T>,
        provider: &dyn OAuthProvider,
        attempt: LoginAttempt,
    ) -> Result<AccessTokenResponse, OAuthErrorResponse>
    where
        T: VAppPermission + PermissionStorage,
    {
        let attempt = verify_device_attempt(attempt)?;
        let device_info = device_flow(provider.device_code_flow_info(), self.client_id)?;

        tracing::debug!(provider = ?provider.name(), "Acquired OAuth provider for device token exchange");

        // Retrieve the real upstream device_code from the login attempt and proxy
        // the token exchange to the upstream provider.
        let upstream_device_code = attempt
            .provider_device_code
            .as_deref()
            .ok_or_else(|| {
                tracing::error!("Login attempt is missing upstream device code");
                internal_error("Login attempt is missing upstream device code")
            })?
            .to_string();

        let upstream_request = UpstreamDeviceTokenRequest {
            client_id: device_info.remote.client_id.clone(),
            device_code: upstream_device_code,
            grant_type: DEVICE_CODE_GRANT_TYPE.to_string(),
            client_secret: device_info
                .remote
                .client_secret
                .0
                .expose_secret()
                .to_string(),
        };

        let client = reqwest::Client::new();
        let response = client
            .request(Method::POST, &device_info.remote.token_endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, HeaderValue::from_static("application/json"))
            .body(serde_urlencoded::to_string(&upstream_request).unwrap())
            .send()
            .await
            .tap_err(|err| tracing::error!(?err, "Token exchange request failed"))
            .map_err(internal_error)?;

        let status = response.status();
        let bytes = response.bytes().await.map_err(internal_error)?;

        // Try to parse as a successful token response. A non-success status is never read as one.
        let parsed = if status.is_success() {
            serde_json::from_slice::<StandardTokenResponse<EmptyExtraTokenFields, BasicTokenType>>(
                &bytes,
            )
            .ok()
        } else {
            tracing::debug!(
                provider = ?provider.name(),
                ?status,
                "Received error response from upstream provider during device exchange"
            );
            None
        };

        match parsed {
            Some(parsed) => {
                // The upstream tokens are kept so that whatever is not handed back to the caller can
                // be revoked
                let upstream = UpstreamTokens {
                    access_token: Some(SecretString::from(parsed.access_token().secret().as_str())),
                    refresh_token: parsed
                        .refresh_token()
                        .map(|token| SecretString::from(token.secret().as_str())),
                };

                // Claim the login attempt (New -> Complete). The attempt can only be claimed after
                // the upstream exchange, since every earlier poll must leave it open. Losing the claim
                // means a concurrent poll completed first, so the tokens this poll obtained are
                // revoked rather than left live and unaccounted for.
                let claimed = ctx.login.claim_device_login_attempt(attempt.clone()).await;
                let attempt = match claimed {
                    Ok(attempt) => Ok(attempt),
                    Err(err) => {
                        tracing::warn!(
                            ?err,
                            "Device login attempt was completed by a concurrent poll"
                        );
                        revoke_upstream_tokens(provider, &attempt, &upstream).await;
                        Err(OAuthErrorResponse::new(
                            OAuthErrorCode::InvalidGrant,
                            Some("Device code has already been exchanged"),
                        ))
                    }
                }?;

                // Fetch user info from the upstream provider
                let info = provider
                    .get_user_info(parsed.access_token().secret())
                    .await
                    .map_err(LoginError::UserInfo)
                    .tap_err(|err| tracing::error!(?err, "Failed to look up user information"))?;

                tracing::debug!("Verified and validated OAuth user via device flow");

                Ok(complete_exchange(
                    ctx,
                    info,
                    provider,
                    &attempt,
                    Issuance::Api {
                        request_idp_token: false,
                    },
                    upstream,
                )
                .await?)
            }
            // The upstream provider did not answer with a token. This might be an error status, a
            // GitHub style 200 error, or one of the pending answers of RFC 8628 §3.5.
            None => Err(upstream_token_error(
                &provider.name().to_string(),
                &bytes,
                status,
            )),
        }
    }
}

/// Verify that the device login attempt can be exchanged
fn verify_device_attempt(attempt: LoginAttempt) -> Result<LoginAttempt, OAuthErrorResponse> {
    if attempt.attempt_state != LoginAttemptState::New {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidGrant,
            Some("Device code has already been exchanged"),
        ))
    } else if attempt
        .expires_at
        .is_none_or(|expires_at| expires_at <= Utc::now())
    {
        // TODO: Change expires_at to be non-optional. A login attempt should always have an expiration.
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::ExpiredToken,
            Some("The device code has expired"),
        ))
    } else {
        Ok(attempt)
    }
}

/// Headers that are safe to forward from an upstream OAuth provider response.
const FORWARDED_HEADERS: &[header::HeaderName] = &[header::CONTENT_TYPE];

/// Copy only allowlisted headers from an upstream response.
fn filter_upstream_headers(upstream: &HeaderMap) -> HeaderMap {
    let mut filtered = HeaderMap::new();
    for name in FORWARDED_HEADERS {
        if let Some(value) = upstream.get(name) {
            filtered.insert(name.clone(), value.clone());
        }
    }
    filtered
}

/// Build a response to the client by proxying an upstream provider's response.
fn proxy_upstream_response(bytes: Bytes, headers: HeaderMap, status: StatusCode) -> Response<Body> {
    let mut client_response = Response::new(Body::from(bytes));
    *client_response.headers_mut() = filter_upstream_headers(&headers);
    *client_response.status_mut() = status;
    client_response
}

/// Convert an upstream answer to a device token request into an OAuth error
fn upstream_token_error(
    provider_name: &str,
    bytes: &[u8],
    status: StatusCode,
) -> OAuthErrorResponse {
    match serde_json::from_slice::<ProxyTokenError>(bytes) {
        Ok(error) => match error.error.client_error() {
            OAuthErrorCode::ServerError => {
                tracing::error!(
                    ?error,
                    ?status,
                    provider_name,
                    "OAuth provider rejected the device token request of the service"
                );
                OAuthErrorResponse::new(OAuthErrorCode::ServerError, None)
            }
            code => {
                tracing::debug!(
                    ?error,
                    ?status,
                    provider_name,
                    "Parsed error response from OAuth provider"
                );
                OAuthErrorResponse::new(code, error.error_description.as_deref())
            }
        },
        Err(_) => {
            tracing::warn!("Remote OAuth provider returned a response that we do not understand");

            OAuthErrorResponse::new(
                OAuthErrorCode::AccessDenied,
                Some(format!("{provider_name} returned a malformed response").as_str()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{self, SET_COOKIE},
    };
    use hyper::body::Bytes;

    use chrono::{TimeDelta, Utc};
    use newtype_uuid::TypedUuid;
    use v_model::{LoginAttempt, schema_ext::LoginAttemptState};

    use dropshot::HttpResponseError;
    use serde_json::json;

    use super::{
        DeviceClient, DeviceCodeRequest, DeviceTokenExchangeRequest, device_flow,
        proxy_upstream_response, upstream_token_error, verify_device_attempt,
    };
    use crate::endpoints::login::oauth::{
        OAuthProviderDeviceInfo,
        flow::{
            client_auth::{ClientAssertion, ClientCredentials, PublicClient, decode_form},
            error::{OAuthErrorCode, OAuthErrorResponse},
        },
    };

    /// A device code is only exchanged while its login attempt is open and unexpired.
    #[test]
    fn device_attempts_are_verified() {
        let attempt = LoginAttempt {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::New,
            client_id: TypedUuid::new_v4(),
            redirect_uri: None,
            state: None,
            pkce_challenge: None,
            pkce_challenge_method: None,
            authz_code: None,
            expires_at: Some(Utc::now() + TimeDelta::try_minutes(5).unwrap()),
            error: None,
            provider: "github".to_string(),
            provider_pkce_verifier: None,
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: super::DEVICE_CODE_GRANT_TYPE.to_string(),
            device_code: Some("device-code".to_string()),
            provider_device_code: Some("upstream-code".to_string()),
            resource: None,
        };

        assert_eq!(
            attempt.id,
            verify_device_attempt(attempt.clone()).unwrap().id
        );

        let exchanged = verify_device_attempt(LoginAttempt {
            attempt_state: LoginAttemptState::Complete,
            ..attempt.clone()
        })
        .unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidGrant, exchanged.error);

        let expired = verify_device_attempt(LoginAttempt {
            expires_at: Some(Utc::now() - TimeDelta::try_minutes(1).unwrap()),
            ..attempt
        })
        .unwrap_err();
        assert_eq!(OAuthErrorCode::ExpiredToken, expired.error);
    }

    /// A device client authenticates with only its client id.
    #[test]
    fn device_clients_send_only_their_client_id() {
        let client_id = TypedUuid::new_v4();

        assert_eq!(
            client_id,
            DeviceClient::try_from(Some(ClientCredentials::Public(PublicClient::new(
                client_id
            ))))
            .ok()
            .unwrap()
            .client_id
        );

        for credentials in [
            None,
            Some(ClientCredentials::Assertion(ClientAssertion::new(
                Some(client_id),
                "assertion".to_string(),
            ))),
        ] {
            assert_eq!(
                OAuthErrorCode::InvalidClient,
                DeviceClient::try_from(credentials).err().unwrap().error
            );
        }
    }

    /// Only the client that the provider's device flow is configured for may run it.
    #[test]
    fn only_the_configured_device_client_may_run_the_device_flow() {
        let device_client = TypedUuid::new_v4();
        let device_info = OAuthProviderDeviceInfo::for_test(device_client);

        assert_eq!(
            device_client,
            device_flow(Some(&device_info), device_client)
                .unwrap()
                .client_id
        );

        let refused = device_flow(Some(&device_info), TypedUuid::new_v4()).unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidClient, refused.error);

        let unsupported = device_flow(None, device_client).unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidRequest, unsupported.error);
    }

    /// The grant of a device exchange request, if it asks for the device code grant
    #[test]
    fn test_upstream_set_cookie_is_stripped_from_error_response() {
        let mut upstream_headers = HeaderMap::new();
        upstream_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        upstream_headers.insert(
            SET_COOKIE,
            HeaderValue::from_static("session=malicious-value; Path=/; HttpOnly"),
        );

        let body = Bytes::from_static(b"{\"error\": \"authorization_pending\"}");
        let response = proxy_upstream_response(body, upstream_headers, StatusCode::FORBIDDEN);

        assert!(
            response.headers().get(SET_COOKIE).is_none(),
            "Upstream Set-Cookie header must not be forwarded to the client"
        );
        assert!(
            response.headers().get(header::CONTENT_TYPE).is_some(),
            "Content-Type should be forwarded from upstream"
        );
    }

    #[test]
    fn test_upstream_cors_headers_are_stripped_from_error_response() {
        let mut upstream_headers = HeaderMap::new();
        upstream_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        upstream_headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        upstream_headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );

        let body = Bytes::from_static(b"{\"error\": \"authorization_pending\"}");
        let response = proxy_upstream_response(body, upstream_headers, StatusCode::BAD_REQUEST);

        assert!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none(),
            "Upstream CORS header must not be forwarded to the client"
        );
        assert!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .is_none(),
            "Upstream CORS credentials header must not be forwarded to the client"
        );
    }

    fn grant(grant_type: &str) -> Result<DeviceCodeRequest, OAuthErrorResponse> {
        DeviceCodeRequest::try_from(DeviceTokenExchangeRequest {
            device_code: "device-code".to_string(),
            grant_type: grant_type.to_string(),
            resource: None,
        })
    }

    /// The form that device clients have always sent is still read the same way.
    #[test]
    fn device_exchange_forms_are_unchanged() {
        let client_id = TypedUuid::new_v4();
        let (id, request) = decode_form::<DeviceTokenExchangeRequest>(&format!(
            "client_id={client_id}&device_code=device-code&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
        ))
        .unwrap();

        assert_eq!(Some(client_id), id);
        assert_eq!("device-code", request.device_code);
        assert_eq!(super::DEVICE_CODE_GRANT_TYPE, request.grant_type);
    }

    #[test]
    fn test_valid_device_grant_type_is_accepted() {
        assert_eq!(
            "device-code",
            grant("urn:ietf:params:oauth:grant-type:device_code")
                .unwrap()
                .device_code
        );
    }

    #[test]
    fn test_other_device_grant_types_are_rejected() {
        for grant_type in [
            "authorization_code",
            "",
            "device_code",
            "urn:ietf:params:oauth:grant-type:device_Code",
            "urn:ietf:params:oauth:grant-type:authorization_code",
        ] {
            assert_eq!(
                OAuthErrorCode::UnsupportedGrantType,
                grant(grant_type).unwrap_err().error,
                "{grant_type} was accepted"
            );
        }
    }

    fn error_json(error: &OAuthErrorResponse) -> serde_json::Value {
        serde_json::to_value(error).unwrap()
    }

    /// The upstream answers of RFC 8628 §3.5 keep their code and are answered with 400. An
    /// unknown code is reported as invalid_grant. An error in the request that the service made
    /// upstream is a server error. A body that is not an OAuth error is access_denied.
    #[test]
    fn upstream_device_answers_become_oauth_errors() {
        let pending = upstream_token_error(
            "github",
            br#"{"error":"authorization_pending","error_description":"waiting"}"#,
            StatusCode::BAD_REQUEST,
        );
        assert_eq!(
            json!({ "error": "authorization_pending", "error_description": "waiting" }),
            error_json(&pending)
        );
        assert_eq!(400, pending.status_code().as_u16());

        // GitHub answers a device poll with a 200 that carries the error
        let slow_down = upstream_token_error("github", br#"{"error":"slow_down"}"#, StatusCode::OK);
        assert_eq!(json!({ "error": "slow_down" }), error_json(&slow_down));
        assert_eq!(400, slow_down.status_code().as_u16());

        let unknown = upstream_token_error(
            "github",
            br#"{"error":"incorrect_device_code"}"#,
            StatusCode::BAD_REQUEST,
        );
        assert_eq!(json!({ "error": "invalid_grant" }), error_json(&unknown));

        for code in [
            "invalid_client",
            "invalid_request",
            "invalid_scope",
            "unauthorized_client",
            "unsupported_grant_type",
        ] {
            let misconfigured = upstream_token_error(
                "github",
                format!(r#"{{"error":"{code}","error_description":"bad client secret"}}"#)
                    .as_bytes(),
                StatusCode::UNAUTHORIZED,
            );
            assert_eq!(
                json!({ "error": "server_error" }),
                error_json(&misconfigured)
            );
            assert_eq!(500, misconfigured.status_code().as_u16(), "{code}");
        }

        let malformed = upstream_token_error("github", b"<html>", StatusCode::BAD_GATEWAY);
        assert_eq!(
            json!({ "error": "access_denied", "error_description": "github returned a malformed response" }),
            error_json(&malformed)
        );
    }

    /// Device tokens are only issued for the REST API, so a request may name the REST API as its
    /// resource and a request that names any other resource is refused.
    #[test]
    fn device_tokens_are_issued_for_the_api() {
        let client = || DeviceClient {
            client_id: TypedUuid::new_v4(),
        };
        let request = |resource: &str| DeviceCodeRequest {
            device_code: "device-code".to_string(),
            resource: Some(resource.to_string()),
        };
        let public_url = "https://api.example.com";

        assert!(request(public_url).grant(public_url, client()).is_ok());
        for resource in [
            "https://api.example.com/mcp",
            "https://elsewhere.example.com",
        ] {
            let refused = request(resource).grant(public_url, client()).err().unwrap();
            assert_eq!(OAuthErrorCode::InvalidTarget, refused.error);
        }
    }
}
