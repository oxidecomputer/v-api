// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use chrono::{TimeDelta, Utc};
use cookie::{Cookie, SameSite};
use dropshot::{
    ApiEndpointBodyContentType, ExtractorMetadata, HttpError, HttpResponseHeaders, HttpResponseOk,
    HttpResponseTemporaryRedirect, Path, Query, RequestContext, RequestInfo, ServerContext,
    SharedExtractor, http_response_temporary_redirect,
};
use http::{HeaderValue, header::SET_COOKIE};
use newtype_uuid::TypedUuid;
use oauth2::{
    AuthorizationCode, CsrfToken, PkceCodeChallenge, PkceCodeVerifier, Scope, TokenResponse,
};

use schemars::JsonSchema;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt::Debug, ops::Add};
use tap::TapFallible;
use tracing::instrument;
use url::Url;
use v_model::{
    LoginAttempt, LoginAttemptId, NewLoginAttempt, OAuthClient, OAuthClientId,
    permissions::PermissionStorage, schema_ext::LoginAttemptState,
};

use super::super::{OAuthProvider, OAuthProviderName, OAuthProviderNameParam};
use super::client_auth::{ClientAuthenticated, ClientCredentials, ClientSecret, PublicClient};
use super::error::{OAuthErrorCode, OAuthErrorResponse};
use super::{
    Issuance, UpstreamTokens, requested_scope,
    token::{AccessTokenResponse, TokenGrant},
    token_response,
};
use crate::context::login::LoginAttemptCode;
use crate::context::oauth::ClientAuthenticationError;
use crate::endpoints::login::UserInfoProvider;
use crate::{
    authn::audience::Audience,
    context::{ApiContext, VContext},
    endpoints::login::{
        LoginError, UserInfo,
        oauth::{CheckOAuthClient, OAuthProviderAuthorizationCodePkceInfo},
    },
    error::ApiError,
    permissions::VAppPermission,
    response::bad_request,
    util::{
        request::RequestCookies,
        response::{internal_error, to_internal_error, unauthorized},
    },
};

static LOGIN_ATTEMPT_COOKIE: &str = "__v_login";
static LOGIN_ATTEMPT_COOKIE_PATH: &str = "/login/oauth/";

/// All paths under which a login attempt cookie may exist and therefore must be
/// destroyed when clearing it. The scoped path matches
/// [`build_login_attempt_cookie`]; the root path is included so that stale
/// cookies issued under previous (unscoped) cookie settings are also cleared.
static LOGIN_ATTEMPT_COOKIE_PATHS: [&str; 2] = [LOGIN_ATTEMPT_COOKIE_PATH, "/"];

/// Build the login attempt cookie with consistent attributes.
/// The `Path` is scoped to the OAuth login endpoints so the cookie is not
/// sent to unrelated paths on the same domain.
fn build_login_attempt_cookie<'a>(
    value: &'a str,
    public_url: &str,
    max_age_secs: i64,
) -> Cookie<'a> {
    let mut cookie = Cookie::new(LOGIN_ATTEMPT_COOKIE, value.to_string());
    cookie.set_path(LOGIN_ATTEMPT_COOKIE_PATH);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_secure(public_url.starts_with("https"));
    cookie.set_max_age(cookie::time::Duration::seconds(max_age_secs));
    cookie
}

/// Build a cookie that clears the login attempt cookie at the given `path`.
/// The attributes mirror [`build_login_attempt_cookie`] so that browsers
/// reliably match and remove the previously set cookie.
fn build_login_attempt_clear_cookie(path: &str, public_url: &str) -> Cookie<'static> {
    let mut cookie = Cookie::new(LOGIN_ATTEMPT_COOKIE, String::new());
    cookie.set_path(path.to_owned());
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_secure(public_url.starts_with("https"));
    cookie.set_max_age(cookie::time::Duration::seconds(0));
    cookie
}

/// Build the `Set-Cookie` header values that destroy the login attempt cookie
/// at every path it may have been issued under. This is used to tear down the
/// attempt cookie on both successful and failed callbacks, and guards against
/// conflicts caused by stale cookies left over from previous cookie settings.
fn login_attempt_clear_cookies(public_url: &str) -> Result<Vec<HeaderValue>, HttpError> {
    LOGIN_ATTEMPT_COOKIE_PATHS
        .iter()
        .map(|path| {
            let cookie = build_login_attempt_clear_cookie(path, public_url);
            HeaderValue::from_str(&cookie.to_string()).map_err(to_internal_error)
        })
        .collect()
}

/// The query of an authorization request (RFC 6749 §4.1.1) as it was submitted,
/// prior to validation.
#[derive(Debug, Deserialize, JsonSchema)]
struct AuthorizationQueryForm {
    client_id: TypedUuid<OAuthClientId>,
    /// A redirect uri that is registered to the requested client. A client
    /// with only one registered redirect URI may omit it.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    redirect_uri: Option<String>,
    /// Must be "code".
    #[schemars(required)]
    #[serde(default, deserialize_with = "super::optional_parameter")]
    response_type: Option<String>,
    #[serde(default, deserialize_with = "super::optional_parameter")]
    state: Option<String>,
    #[serde(default, deserialize_with = "super::optional_parameter")]
    scope: Option<String>,
    /// PKCE code challenge (RFC 7636 §4.2). Required for all authorization
    /// code flows.
    #[schemars(required)]
    #[serde(default, deserialize_with = "super::optional_parameter")]
    code_challenge: Option<String>,
    /// PKCE code challenge method. Must be "S256".
    #[schemars(required)]
    #[serde(default, deserialize_with = "super::optional_parameter")]
    code_challenge_method: Option<String>,
    /// The resource that the access token is requested for (RFC 8707 §2). If
    /// omitted it is assumed that this is a request for the REST API
    #[serde(default, deserialize_with = "super::optional_parameter")]
    resource: Option<String>,
}

/// The query of an authorization request
#[derive(Debug)]
pub struct AuthorizationQuery(AuthorizationQueryForm);

#[async_trait]
impl SharedExtractor for AuthorizationQuery {
    async fn from_request<Context: ServerContext>(
        rqctx: &RequestContext<Context>,
    ) -> Result<Self, HttpError> {
        Ok(Self(
            Query::<AuthorizationQueryForm>::from_request(rqctx)
                .await?
                .into_inner(),
        ))
    }

    fn metadata(body_content_type: ApiEndpointBodyContentType) -> ExtractorMetadata {
        Query::<AuthorizationQueryForm>::metadata(body_content_type)
    }
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct OAuthAuthzCodeRedirectHeaders {
    #[serde(rename = "set-cookies")]
    cookies: String,
    location: String,
}

/// Validate the PKCE code challenge. For S256, this must be a base64url-no-pad
/// encoding of a SHA256 hash, which is always exactly 43 characters of [A-Za-z0-9_-]
/// (RFC 7636 §4.2).
fn validate_code_challenge(code_challenge: Option<&str>) -> Result<&str, OAuthErrorResponse> {
    let code_challenge = code_challenge.ok_or_else(|| {
        OAuthErrorResponse::new(
            OAuthErrorCode::InvalidRequest,
            Some("Missing code_challenge"),
        )
    })?;

    if !BASE64_URL_SAFE_NO_PAD
        .decode(code_challenge)
        .is_ok_and(|bytes| bytes.len() == 32)
    {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidRequest,
            Some(
                "Invalid code_challenge. Must be a base64url-encoded SHA256 hash (43 characters).",
            ),
        ))
    } else {
        Ok(code_challenge)
    }
}

/// Validate that the PKCE challenge method is S256. The plain method is never
/// accepted.
fn validate_code_challenge_method(method: Option<&str>) -> Result<&str, OAuthErrorResponse> {
    if let Some(method @ "S256") = method {
        Ok(method)
    } else {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidRequest,
            Some("Unsupported code_challenge_method. Only S256 is supported."),
        ))
    }
}

/// Validate that response_type is "code" per RFC 6749 §4.1.1.
fn validate_response_type(response_type: Option<&str>) -> Result<(), OAuthErrorResponse> {
    match response_type {
        Some("code") => Ok(()),
        Some(_) => Err(OAuthErrorResponse::new(
            OAuthErrorCode::UnsupportedResponseType,
            Some("Only response_type=code is supported"),
        )),
        None => Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidRequest,
            Some("Missing response_type"),
        )),
    }
}

/// A validated authorization request
struct AuthorizationRequest {
    state: Option<String>,
    scope: String,
    code_challenge: String,
    code_challenge_method: String,
    resource: Option<String>,
}

/// Get the audience of the resource that a login through the provider requests
/// access to
#[cfg_attr(not(feature = "mcp"), allow(unused_variables))]
fn authorized_audience<T>(
    ctx: &VContext<T>,
    provider: &OAuthProviderName,
    resource: Option<&str>,
) -> Result<Audience, OAuthErrorResponse>
where
    T: VAppPermission,
{
    match Audience::for_resource(ctx.public_url(), resource) {
        Some(Audience::Api) => Ok(Audience::Api),
        #[cfg(feature = "mcp")]
        Some(Audience::Mcp) if ctx.mcp_provider() == Some(provider) => Ok(Audience::Mcp),
        #[cfg(feature = "mcp")]
        Some(Audience::Mcp) => Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidTarget,
            Some("The resource is not available through this provider"),
        )),
        None => Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidTarget,
            Some("Unknown resource"),
        )),
    }
}

/// Get the scope that a login for the audience may be granted
#[cfg_attr(not(feature = "mcp"), allow(unused_variables))]
fn audience_scope<T>(
    ctx: &VContext<T>,
    audience: Audience,
    scope: String,
) -> Result<String, OAuthErrorResponse>
where
    T: VAppPermission,
{
    match audience {
        Audience::Api => Ok(scope),
        #[cfg(feature = "mcp")]
        Audience::Mcp => scope
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .map(|scope| {
                ctx.mcp_scopes()
                    .iter()
                    .find(|allowed| *allowed == scope)
                    .cloned()
                    .ok_or_else(|| {
                        OAuthErrorResponse::new(
                            OAuthErrorCode::InvalidScope,
                            Some("A requested scope is not available to MCP clients"),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|scopes| scopes.join(" ")),
    }
}

/// Get the audience that a token is issued for when the requested resource is
/// checked against the resource that the login attempt authorized (RFC 8707 §2.2)
fn granted_audience(
    public_url: &str,
    authorized: Option<&str>,
    requested: Option<&str>,
) -> Result<Audience, OAuthErrorResponse> {
    let authorized = Audience::for_resource(public_url, authorized).ok_or_else(|| {
        tracing::error!(?authorized, "Login attempt authorized an unknown resource");
        internal_error("Login attempt authorized an unknown resource")
    })?;

    match requested.map(|resource| Audience::for_resource(public_url, Some(resource))) {
        None => Ok(authorized),
        Some(Some(requested)) if requested == authorized => Ok(authorized),
        Some(_) => Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidTarget,
            Some("The resource was not authorized"),
        )),
    }
}

impl AuthorizationRequest {
    /// Parse an authorization code request that uses PKCE (RFC 6749 §4.1.1, RFC 7636 §4.3)
    fn parse<T>(query: AuthorizationQueryForm) -> Result<Self, OAuthErrorResponse>
    where
        T: VAppPermission,
    {
        validate_response_type(query.response_type.as_deref()).and_then(|()| {
            let code_challenge_method =
                validate_code_challenge_method(query.code_challenge_method.as_deref())?.to_string();
            let code_challenge =
                validate_code_challenge(query.code_challenge.as_deref())?.to_string();
            let scope = requested_scope::<T>(query.scope.as_deref())?;

            Ok(Self {
                state: query.state,
                scope,
                code_challenge,
                code_challenge_method,
                resource: query.resource,
            })
        })
    }
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn get_public_pkce_provider_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
) -> Result<HttpResponseOk<OAuthProviderAuthorizationCodePkceInfo>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let path = path.into_inner();

    tracing::trace!("Getting OAuth data for {}", path.provider);

    let provider = rqctx
        .v_ctx()
        .get_oauth_provider(&path.provider)
        .await
        .map_err(ApiError::OAuth)?;

    Ok(HttpResponseOk(
        provider
            .authz_code_pkce_flow_info()
            .cloned()
            .ok_or_else(|| bad_request("Provider does not support web pkce clients"))?,
    ))
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn authz_code_redirect_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
    query: AuthorizationQuery,
) -> Result<HttpResponseTemporaryRedirect, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    authz_code_redirect(rqctx.v_ctx(), &path.into_inner().provider, query).await
}

/// Start an authorization code login through the provider
pub(crate) async fn authz_code_redirect<T>(
    ctx: &VContext<T>,
    provider: &OAuthProviderName,
    AuthorizationQuery(query): AuthorizationQuery,
) -> Result<HttpResponseTemporaryRedirect, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let client = ctx
        .oauth
        .get_registered_client(
            &ctx.builtin_registration_user(),
            &query.client_id,
            query.redirect_uri.as_deref(),
        )
        .await?;
    let redirect_uri = query
        .redirect_uri
        .clone()
        .or_else(|| {
            client
                .redirect_uris
                .first()
                .map(|registered| registered.redirect_uri.clone())
        })
        .ok_or(ClientAuthenticationError::UnknownRedirectUri)?;

    tracing::debug!(?client.id, ?redirect_uri, "Verified client id and redirect uri");

    let state = query.state.clone();

    match start_login(ctx, provider, &client, redirect_uri.clone(), query).await {
        Ok(redirect) => Ok(redirect),
        Err(error) => error_redirect(&redirect_uri, ctx.public_url(), state.as_deref(), &error),
    }
}

/// Send an authorization error to the client through its redirect URI (RFC 6749 §4.1.2.1)
fn error_redirect(
    redirect_uri: &str,
    issuer: &str,
    state: Option<&str>,
    error: &OAuthErrorResponse,
) -> Result<HttpResponseTemporaryRedirect, OAuthErrorResponse> {
    let mut url = Url::parse(redirect_uri).map_err(|err| {
        tracing::error!(?err, "Registered redirect URI is not a valid URL");
        OAuthErrorResponse::new(OAuthErrorCode::ServerError, None)
    })?;

    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("error", &error.error.name());
        if let Some(description) = &error.error_description {
            pairs.append_pair("error_description", description);
        }
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", issuer);
    }

    Ok(http_response_temporary_redirect(url.to_string())?)
}

/// Start a login for the client through the provider
async fn start_login<T>(
    ctx: &VContext<T>,
    provider: &OAuthProviderName,
    client: &OAuthClient,
    redirect_uri: String,
    query: AuthorizationQueryForm,
) -> Result<HttpResponseTemporaryRedirect, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let request = AuthorizationRequest::parse::<T>(query)?;
    let audience = authorized_audience(ctx, provider, request.resource.as_deref())?;
    let scope = audience_scope(ctx, audience, request.scope)?;

    // Find the configured provider for the requested remote backend. We should always have a valid
    // provider value, so if this fails then a 500 is returned
    let provider = ctx
        .get_oauth_provider(provider)
        .await
        .map_err(ApiError::OAuth)?;

    tracing::debug!(provider = ?provider.name(), "Acquired OAuth provider for authz code login");

    // Construct a new login attempt with the minimum required values
    let mut attempt = NewLoginAttempt::new(
        provider.name().to_string(),
        client.id,
        Some(redirect_uri),
        scope,
        "authorization_code".to_string(),
    )
    .map_err(|err| {
        tracing::error!(?err, "Attempted to construct invalid login attempt");
        internal_error("Attempted to construct invalid login attempt".to_string())
    })?;

    // Set a default expiration for the login attempt
    // TODO: Make this configurable
    attempt.expires_at = Some(Utc::now().add(TimeDelta::try_minutes(5).unwrap()));

    // Store the client's state value as-is. Per RFC 6749 §4.1.1, the
    // authorization server MUST return the state parameter unmodified. The
    // value will be properly percent-encoded when it is placed into the
    // redirect URL by `callback_url()` via `append_pair`.
    attempt.state = request.state;

    // Always store the client's PKCE challenge so we can verify it during the
    // token exchange. This is the client-to-v-api PKCE leg and is mandatory
    // for all flows.
    attempt.pkce_challenge = Some(request.code_challenge);
    attempt.pkce_challenge_method = Some(request.code_challenge_method);
    attempt.resource = Some(audience.uri(ctx.public_url()));

    // If the remote provider supports PKCE, also set up a challenge for the
    // v-api-to-remote leg. This is independent of the client-to-v-api PKCE above.
    let remote_pkce_challenge = if provider.supports_pkce() {
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        attempt.provider_pkce_verifier = Some(pkce_verifier.secret().to_string());
        Some(pkce_challenge)
    } else {
        None
    };

    // Store the generated attempt
    let attempt = ctx
        .login
        .create_login_attempt(attempt)
        .await
        .map_err(to_internal_error)?;

    tracing::info!(?attempt.id, "Created login attempt");

    Ok(oauth_redirect_response(
        ctx.public_url(),
        &*provider,
        &attempt,
        remote_pkce_challenge,
    )?)
}

fn oauth_redirect_response(
    public_url: &str,
    provider: &dyn OAuthProvider,
    attempt: &LoginAttempt,
    code_challenge: Option<PkceCodeChallenge>,
) -> Result<HttpResponseTemporaryRedirect, HttpError> {
    // We may fail if the provider configuration is not correctly configured
    // TODO: This behavior should be changed so that clients are precomputed. We do not need to be
    // constructing a new client on every request. That said, we need to ensure the client does not
    // maintain state between requests
    let client = provider.as_web_client().map_err(to_internal_error)?;

    // Create an attempt cookie header for storing the login attempt. This also acts as our csrf
    // check
    let attempt_id_str = attempt.id.to_string();
    let cookie = build_login_attempt_cookie(&attempt_id_str, public_url, 600);
    let login_cookie = HeaderValue::from_str(&cookie.to_string()).map_err(to_internal_error)?;

    // Generate the url to the remote provider that the user will be redirected to
    let mut authz_url = client
        .authorize_url(|| CsrfToken::new(attempt.id.to_string()))
        .add_scopes(
            provider
                .default_scopes()
                .iter()
                .map(|s| Scope::new(s.to_string()))
                .collect::<Vec<_>>(),
        );

    // If the caller has provided a code challenge, add it to the url
    if let Some(challenge) = code_challenge {
        authz_url = authz_url.set_pkce_challenge(challenge);
    };

    let mut redirect = http_response_temporary_redirect(authz_url.url().0.to_string())?;
    redirect.headers_mut().append(SET_COOKIE, login_cookie);

    Ok(redirect)
}

fn verify_csrf(
    request: &RequestInfo,
    query: &OAuthAuthzCodeReturnQuery,
) -> Result<TypedUuid<LoginAttemptId>, HttpError> {
    // If we are missing the expected state parameter then we can not proceed at
    // all with verifying this callback request. We also do not have a redirect
    // uri to send the user to so we instead report unauthorized
    let attempt_id = query
        .state
        .as_ref()
        .ok_or_else(|| {
            tracing::warn!("OAuth callback is missing a state parameter");
            bad_request("Invalid or missing OAuth state parameter")
        })?
        .parse()
        .map_err(|err| {
            tracing::warn!(?err, "Failed to parse state");
            bad_request("Invalid or missing OAuth state parameter")
        })?;

    // The client must present the attempt cookie at a minimum. Without it we
    // are unable to lookup a login attempt to match against. Without the cookie
    // to verify the state parameter we can not determine a redirect uri so we
    // instead report a bad request.
    //
    // A client may present more than one cookie with this name if it is holding
    // stale cookies issued under previous cookie settings. Because the wire
    // format for request cookies only carries the name and value (never the
    // Path/Secure/etc. attributes), we cannot distinguish the canonical cookie
    // by its attributes here. Instead we accept the request only if one of the
    // presented cookies carries the value we issued for this attempt via
    // build_login_attempt_cookie (i.e. its value matches the CSRF state); any
    // stale cookies with mismatched values are ignored.
    let attempt_cookies = request.cookies(LOGIN_ATTEMPT_COOKIE);
    if attempt_cookies.is_empty() {
        tracing::warn!("OAuth callback is missing a login state cookie");
        return Err(bad_request("Invalid or missing OAuth state parameter"));
    }

    let has_matching_cookie = attempt_cookies.iter().any(|cookie| {
        cookie
            .value()
            .parse::<TypedUuid<LoginAttemptId>>()
            .map(|value| value == attempt_id)
            .unwrap_or(false)
    });

    // Verify that the attempt_id returned from the state matches one of the
    // presented cookie values. If none match we can not lookup a redirect uri
    // so we instead return a bad request.
    if has_matching_cookie {
        Ok(attempt_id)
    } else {
        tracing::warn!(
            ?attempt_id,
            "OAuth state does not match any presented login attempt cookie"
        );
        Err(bad_request("Invalid or missing OAuth state parameter"))
    }
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct OAuthAuthzCodeReturnQuery {
    pub state: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
}

// The query carries the authorization code the upstream provider issued, which must not be
// recorded in the request span
#[instrument(skip(rqctx, query), err(Debug))]
pub async fn authz_code_callback_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<OAuthProviderNameParam>,
    query: Query<OAuthAuthzCodeReturnQuery>,
) -> Result<HttpResponseTemporaryRedirect, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let path = path.into_inner();
    let query = query.into_inner();

    // Build the Set-Cookie headers that destroy every login attempt cookie.
    // These are attached to both successful and failed responses so that a
    // completed or failed login never leaves a lingering (or stale) attempt
    // cookie behind.
    let clear_cookies = login_attempt_clear_cookies(ctx.public_url())?;

    // Run the callback flow. On any failure we still want to destroy the login
    // attempt cookies, so the clearing headers are attached to the error in the
    // match below.
    let result = async {
        let provider = ctx
            .get_oauth_provider(&path.provider)
            .await
            .map_err(ApiError::OAuth)?;

        tracing::debug!(provider = ?provider.name(), "Acquired OAuth provider for authz code exchange");

        // Verify and extract the attempt id before performing any work
        let attempt_id = verify_csrf(&rqctx.request, &query)?;
        let location =
            authz_code_callback_op_inner(ctx, &attempt_id, query.code, query.error).await?;
        http_response_temporary_redirect(location)
    }
    .await;

    match result {
        Ok(mut redirect) => {
            for cookie in &clear_cookies {
                redirect.headers_mut().append(SET_COOKIE, cookie.clone());
            }
            Ok(redirect)
        }
        Err(mut err) => {
            for cookie in &clear_cookies {
                err.headers_mut().append(SET_COOKIE, cookie.clone());
            }
            Err(err)
        }
    }
}

pub async fn authz_code_callback_op_inner<T>(
    ctx: &VContext<T>,
    attempt_id: &TypedUuid<LoginAttemptId>,
    code: Option<String>,
    error: Option<String>,
) -> Result<String, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    // We have now verified the attempt id and can use it to look up the rest of
    // the login attempt material to try and complete the flow
    let mut attempt = ctx
        .login
        .get_login_attempt(attempt_id)
        .await
        .map_err(to_internal_error)?
        .ok_or_else(|| {
            // If we fail to find a matching attempt, there is not much we can do other than return
            // unauthorized
            unauthorized()
        })
        .and_then(|attempt| {
            if attempt.attempt_state == LoginAttemptState::New {
                Ok(attempt)
            } else {
                Err(unauthorized())
            }
        })?;

    // Re-validate the redirect URI against the OAuth client's current registered URIs.
    // The URI was checked when the login attempt was created, but it may have been removed
    // since then. We must not redirect to a URI that is no longer registered (TOCTOU).
    let client = ctx
        .oauth
        .get_oauth_client(&ctx.builtin_registration_user(), &attempt.client_id)
        .await?;
    if !attempt
        .redirect_uri
        .as_deref()
        .is_some_and(|uri| client.is_redirect_uri_valid(uri))
    {
        tracing::warn!(
            redirect_uri = ?attempt.redirect_uri,
            client_id = ?attempt.client_id,
            "Login attempt redirect URI is no longer registered on the OAuth client"
        );
        return Err(unauthorized());
    }

    attempt = match (code, error) {
        (Some(code), None) => {
            tracing::info!(?attempt.id, "Received valid login attempt. Storing authorization code");

            // Store the authorization code returned by the underlying OAuth provider and transition the
            // attempt to the awaiting state
            ctx.login
                .set_login_provider_authz_code(attempt, code.to_string())
                .await
                .map_err(to_internal_error)?
        }
        // If the remote provider returned an error than we can not accept the authorization
        // flow. We are intentionally dropping the code here as we do not get debugging value in
        // keeping it, but are accepting risk of holding an unused authorization code.
        (_code, error) => {
            tracing::info!(?attempt.id, ?error, "Received an error response from the remote server");

            // When a user has explicitly denied access we want to forward that error message
            // onwards to the upstream requester. All other errors should be opaque to the
            // original requester and are returned as server errors
            let error_message = match error.as_deref() {
                Some("access_denied") => "access_denied",
                _ => "server_error",
            };

            // TODO: Specialize the returned error
            ctx.login
                .fail_login_attempt(
                    attempt,
                    LoginAttemptState::New,
                    Some(error_message),
                    error.as_deref(),
                )
                .await
                .map_err(to_internal_error)?
        }
    };

    // Redirect back to the original authenticator
    attempt.callback_url(ctx.public_url()).map_err(|err| {
        tracing::error!(?err, redirect_uri = ?attempt.redirect_uri, "Login attempt contains an invalid redirect URI");
        to_internal_error(err)
    })?.ok_or_else(|| {
        tracing::error!("Login attempt has no redirect URI");
        internal_error("Login attempt has no redirect URI")
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OAuthAuthzCodeExchangeQuery {
    #[serde(default)]
    pub request_idp_token: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OAuthAuthzCodeExchangeBody {
    pub redirect_uri: String,
    pub grant_type: String,
    pub code: String,
    /// PKCE code verifier (RFC 7636 §4.1). Required for all authorization
    /// code exchanges.
    pub code_verifier: String,
    /// The resource that the access token is requested for (RFC 8707 §2). It
    /// must be the resource that was authorized.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub resource: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct OAuthAuthzCodeExchangeResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    /// The scope granted to the access token per RFC 6749 §5.1. An empty
    /// string indicates no permissions. Use "full" for all permissions.
    pub scope: String,
    /// Access token issued by the upstream identity provider. Only returned
    /// when the caller requested it and holds the `RetrieveRemoteAccessToken`
    /// permission.
    pub idp_token: Option<String>,
    /// Refresh token issued by the upstream identity provider. Returned under
    /// the same conditions as `idp_token`, and only when the provider issued
    /// one.
    pub idp_refresh_token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema, Serialize)]
pub struct OAuthAuthzCodeIdpToken {
    pub token: String,
}

#[instrument(skip(rqctx, body), err(Debug))]
pub async fn authz_code_exchange_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    query: Query<OAuthAuthzCodeExchangeQuery>,
    path: Path<OAuthProviderNameParam>,
    body: ClientAuthenticated<OAuthAuthzCodeExchangeBody, CodeExchangeCredentials>,
) -> Result<HttpResponseHeaders<HttpResponseOk<OAuthAuthzCodeExchangeResponse>>, OAuthErrorResponse>
where
    T: VAppPermission + PermissionStorage,
{
    let grant = AuthorizationCodeRequest::try_from(body.body)?
        .grant(body.credentials, query.into_inner().request_idp_token);
    let response = TokenGrant::AuthorizationCode(grant)
        .exchange(rqctx.v_ctx(), Some(&path.into_inner().provider))
        .await?;

    Ok(token_response(HttpResponseOk(response.into())))
}

impl From<AccessTokenResponse> for OAuthAuthzCodeExchangeResponse {
    fn from(response: AccessTokenResponse) -> Self {
        Self {
            access_token: response.access_token,
            token_type: response.token_type,
            expires_in: response.expires_in,
            scope: response.scope,
            idp_token: response.idp_token,
            idp_refresh_token: response.idp_refresh_token,
        }
    }
}

/// An authorization code token request (RFC 6749 §4.1.3) without its grant type or client
/// credentials
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuthorizationCodeRequest {
    /// The redirect URI that the authorization request was sent with. OAuth 2.1
    /// clients do not send it, because PKCE already binds the code to the
    /// client (OAuth 2.1 §10.2). When it is sent it must match the redirect
    /// URI of the authorization request.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub redirect_uri: Option<String>,
    pub code: String,
    /// PKCE code verifier (RFC 7636 §4.1). Required for all authorization
    /// code exchanges.
    pub code_verifier: String,
    /// The resource that the access token is requested for (RFC 8707 §2). It
    /// must be the resource that was authorized.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub resource: Option<String>,
}

impl TryFrom<OAuthAuthzCodeExchangeBody> for AuthorizationCodeRequest {
    type Error = OAuthErrorResponse;

    /// Convert a provider code exchange request into an authorization code request
    fn try_from(body: OAuthAuthzCodeExchangeBody) -> Result<Self, Self::Error> {
        if body.grant_type == "authorization_code" {
            Ok(Self {
                redirect_uri: Some(body.redirect_uri),
                code: body.code,
                code_verifier: body.code_verifier,
                resource: body.resource,
            })
        } else {
            Err(OAuthErrorResponse::new(
                OAuthErrorCode::UnsupportedGrantType,
                None,
            ))
        }
    }
}

impl AuthorizationCodeRequest {
    /// Get the grant of the request for the client that sent it
    pub(crate) fn grant(
        self,
        client: CodeExchangeCredentials,
        request_idp_token: bool,
    ) -> AuthorizationCodeGrant {
        AuthorizationCodeGrant {
            request: self,
            client,
            request_idp_token,
        }
    }
}

/// An authorization code grant along with the credentials of the client that
/// presents it
pub struct AuthorizationCodeGrant {
    request: AuthorizationCodeRequest,
    client: CodeExchangeCredentials,
    request_idp_token: bool,
}

impl AuthorizationCodeGrant {
    /// Get the code that identifies the login attempt of this grant
    pub(crate) fn login_attempt_code(&self) -> LoginAttemptCode<'_> {
        LoginAttemptCode::AuthorizationCode(&self.request.code)
    }

    /// Exchange the login attempt of this grant for an access token through
    /// the provider
    pub(crate) async fn exchange<T>(
        self,
        ctx: &VContext<T>,
        provider: &dyn OAuthProvider,
        attempt: LoginAttempt,
    ) -> Result<AccessTokenResponse, OAuthErrorResponse>
    where
        T: VAppPermission + PermissionStorage,
    {
        let redirect_uri =
            exchange_redirect_uri(self.request.redirect_uri, attempt.redirect_uri.as_deref())?;

        let client = self
            .client
            .authenticate(ctx, provider, &redirect_uri)
            .await?;

        tracing::debug!("Authenticated client for code exchange");

        let attempt = verify_login_attempt(
            attempt,
            client.id,
            &redirect_uri,
            &self.request.code_verifier,
        )?;

        tracing::debug!("Verified login attempt");

        let issuance = Issuance::new(
            granted_audience(
                ctx.public_url(),
                attempt.resource.as_deref(),
                self.request.resource.as_deref(),
            )?,
            self.request_idp_token,
        )?;

        // Atomically claim this login attempt before doing any remote work. This transitions
        // the attempt from RemoteAuthenticated -> Complete in a single conditional UPDATE,
        // ensuring that a concurrent request using the same authorization code will fail.
        // Per RFC 6749 §4.1.2, authorization codes MUST be single-use.
        let attempt_id = attempt.id;
        let attempt = ctx
            .login
            .claim_login_attempt(attempt)
            .await
            .map_err(|err| {
                tracing::warn!(
                    ?err,
                    ?attempt_id,
                    "Failed to claim login attempt (may have been consumed by a concurrent request)"
                );
                OAuthErrorResponse::new(
                    OAuthErrorCode::InvalidGrant,
                    Some("Authorization code has already been used"),
                )
            })?;

        tracing::debug!("Claimed login attempt");

        // Now that the attempt has been claimed, use it to fetch user information from the
        // remote provider. If this fails, the attempt is already consumed and the user must
        // re-authenticate. The upstream tokens are always preserved here so that
        // revocation can be deferred until after the permission check.
        let (info, upstream) = fetch_user_info(ctx.public_url(), provider, &attempt).await?;

        tracing::debug!("Retrieved user information from remote provider");

        Ok(super::complete_exchange(ctx, info, provider, &attempt, issuance, upstream).await?)
    }
}

/// The credentials that the client of an authorization code exchange authenticates with
pub enum CodeExchangeCredentials {
    Secret(ClientSecret),
    Public(PublicClient),
}

impl TryFrom<Option<ClientCredentials>> for CodeExchangeCredentials {
    type Error = OAuthErrorResponse;

    fn try_from(credentials: Option<ClientCredentials>) -> Result<Self, Self::Error> {
        match credentials {
            Some(ClientCredentials::Secret(secret)) => Ok(Self::Secret(secret)),
            Some(ClientCredentials::Public(client)) => Ok(Self::Public(client)),
            Some(ClientCredentials::Assertion(_)) => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidClient,
                Some("Client assertions are not accepted for authorization code exchanges"),
            )),
            None => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidClient,
                Some("Missing client credentials"),
            )),
        }
    }
}

impl CodeExchangeCredentials {
    /// Authenticate the client of an authorization code exchange for the redirect URI
    async fn authenticate<T>(
        self,
        ctx: &VContext<T>,
        provider: &dyn OAuthProvider,
        redirect_uri: &str,
    ) -> Result<OAuthClient, OAuthErrorResponse>
    where
        T: VAppPermission + PermissionStorage,
    {
        match self {
            Self::Secret(secret) => ctx
                .oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &secret.client_id(),
                    secret.secret(),
                    redirect_uri,
                    ctx,
                )
                .await
                .map_err(|error| exchange_error(error).for_secret_from(secret.source())),
            Self::Public(client) if is_public_client(provider, &client.client_id()) => ctx
                .oauth
                .get_registered_client(
                    &ctx.builtin_registration_user(),
                    &client.client_id(),
                    Some(redirect_uri),
                )
                .await
                .map_err(exchange_error),
            Self::Public(_) => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidClient,
                Some("Client secret required"),
            )),
        }
    }
}

/// Get the redirect URI that a code exchange is checked against. A request without a redirect URI
/// is checked against the redirect URI of its login attempt (OAuth 2.1 §10.2).
fn exchange_redirect_uri(
    requested: Option<String>,
    authorized: Option<&str>,
) -> Result<String, OAuthErrorResponse> {
    requested
        .or_else(|| authorized.map(str::to_string))
        .ok_or_else(|| {
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Invalid redirect uri"))
        })
}

/// Get the error that a code exchange answers a failed client authentication with. A redirect URI
/// that is not registered to the client can not be the one that the code was issued to (RFC 6749
/// §5.2).
fn exchange_error(error: ClientAuthenticationError) -> OAuthErrorResponse {
    match error {
        ClientAuthenticationError::UnknownRedirectUri => {
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Invalid redirect uri"))
        }
        error => OAuthErrorResponse::from(error),
    }
}

/// Check if the client is the public client of the provider's PKCE flow
fn is_public_client(provider: &dyn OAuthProvider, client_id: &TypedUuid<OAuthClientId>) -> bool {
    provider
        .authz_code_pkce_flow_info()
        .is_some_and(|info| &info.client_id == client_id)
}

/// Verify that the client may exchange the login attempt with the redirect URI and PKCE verifier
fn verify_login_attempt(
    attempt: LoginAttempt,
    client_id: TypedUuid<OAuthClientId>,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<LoginAttempt, OAuthErrorResponse> {
    if attempt.client_id != client_id {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidGrant,
            Some("Invalid client id"),
        ))
    } else if attempt.redirect_uri.as_deref() != Some(redirect_uri) {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidGrant,
            Some("Invalid redirect uri"),
        ))
    } else if attempt.attempt_state != LoginAttemptState::RemoteAuthenticated {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidGrant,
            Some("Grant is in an invalid state"),
        ))
    } else if attempt.expires_at.map(|t| t <= Utc::now()).unwrap_or(true) {
        Err(OAuthErrorResponse::new(
            OAuthErrorCode::InvalidGrant,
            Some("Grant has expired"),
        ))
    } else {
        match attempt.pkce_challenge.as_deref() {
            Some(challenge) => {
                let mut hasher = Sha256::new();
                hasher.update(code_verifier);
                let hash = hasher.finalize();
                let computed_challenge = BASE64_URL_SAFE_NO_PAD.encode(hash);

                if challenge == computed_challenge {
                    Ok(attempt)
                } else {
                    Err(OAuthErrorResponse::new(
                        OAuthErrorCode::InvalidGrant,
                        Some("Invalid pkce verifier"),
                    ))
                }
            }
            // PKCE is mandatory for all authorization code flows. A missing challenge
            // means the login attempt was not properly initialized.
            None => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                Some("Login attempt is missing a PKCE challenge"),
            )),
        }
    }
}

#[instrument(skip(attempt))]
async fn fetch_user_info(
    public_url: &str,
    provider: &dyn OAuthProvider,
    attempt: &LoginAttempt,
) -> Result<(UserInfo, UpstreamTokens), HttpError> {
    // Exchange the stored authorization code with the remote provider for a remote access token
    let client = provider.as_web_client().map_err(to_internal_error)?;

    let mut request = client.exchange_code(AuthorizationCode::new(
        attempt
            .provider_authz_code
            .as_ref()
            .ok_or_else(|| {
                internal_error("Expected authorization code to exist due to attempt state")
            })?
            .to_string(),
    ));

    if let Some(pkce_verifier) = &attempt.provider_pkce_verifier {
        request = request.set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_string()))
    }

    if let Some(expires_in) = provider.expires_in() {
        request = request.add_extra_param("expires_in", expires_in.to_string());
    }

    let oauth_client: oauth2_reqwest::ReqwestClient = provider.client().clone().into();
    let response = request
        .request_async(&oauth_client)
        .await
        .map_err(to_internal_error)?;

    tracing::info!("Fetched access token from remote service");

    // Use the retrieved access token to fetch the user information from the remote API
    let info = provider
        .get_user_info(response.access_token().secret())
        .await
        .map_err(LoginError::UserInfo)
        .tap_err(|err| tracing::error!(?err, "Failed to look up user information"))?;

    tracing::info!("Fetched user info from remote service");

    // Return the upstream tokens alongside the user info so the caller can
    // decide whether to hand them back or revoke them after the permission
    // check. A refresh token is only present when the provider issued one.
    let upstream = UpstreamTokens {
        access_token: Some(SecretString::from(
            response.access_token().secret().as_str(),
        )),
        refresh_token: response
            .refresh_token()
            .map(|token| SecretString::from(token.secret().as_str())),
    };

    Ok((info, upstream))
}

#[cfg(test)]
mod tests {
    use crate::authn::audience::Audience;
    use std::{
        net::{Ipv4Addr, SocketAddrV4},
        ops::Add,
        sync::{Arc, Mutex},
    };

    use chrono::{TimeDelta, Utc};
    use dropshot::{HttpResponse, HttpResponseError, RequestInfo};
    use http::{
        HeaderValue, StatusCode,
        header::{COOKIE, LOCATION, SET_COOKIE},
    };
    use http_body_util::Empty;
    use mockall::predicate::eq;
    use newtype_uuid::TypedUuid;
    use oauth2::PkceCodeChallenge;
    use secrecy::SecretBox;
    use uuid::Uuid;
    use v_model::{
        AccessToken, ApiUser, ApiUserInfo, ApiUserProvider, LoginAttempt, NewApiUser,
        NewApiUserProvider, OAuthClient, OAuthClientRedirectUri,
        schema_ext::LoginAttemptState,
        storage::{
            MockAccessGroupStore, MockAccessTokenStore, MockApiUserProviderStore, MockApiUserStore,
            MockLoginAttemptStore, MockMapperStore, MockOAuthClientStore,
        },
    };

    use crate::{
        authn::jwt::{Jwt, UserClaims},
        context::{
            VContext,
            test_mocks::{MockStorage, mock_context},
        },
        endpoints::login::{
            ExternalUserId, UserInfo,
            oauth::{
                OAuthProviderName,
                flow::{
                    code::{
                        LOGIN_ATTEMPT_COOKIE, OAuthAuthzCodeReturnQuery, OAuthErrorCode,
                        OAuthErrorResponse, authz_code_callback_op_inner, verify_csrf,
                        verify_login_attempt,
                    },
                    should_provide_idp_token,
                },
            },
        },
        permissions::VPermission,
    };

    use super::super::client_auth::{
        ClientAssertion, ClientSecret, PublicClient, SecretSource, tests::mock_client,
    };
    use super::super::{Issuance, UpstreamTokens, complete_exchange};
    use super::{
        AuthorizationCodeRequest, ClientCredentials, CodeExchangeCredentials,
        OAuthAuthzCodeExchangeBody, audience_scope, authorized_audience, authz_code_redirect,
        granted_audience, oauth_redirect_response,
    };
    use crate::context::oauth::ClientAuthenticationError;
    use crate::endpoints::login::oauth::OAuthProvider;
    use v_model::OAuthClientId;

    /// A minimal no-op `OAuthProvider` for unit tests that need to pass a
    /// provider reference to `complete_exchange` without performing any real
    /// network I/O.  `authz_code_flow_info` returns `None`, so
    /// `revoke_upstream_token` will short-circuit immediately.
    #[derive(Debug)]
    struct NoOpOAuthProvider {
        client: reqwest::Client,
    }

    impl NoOpOAuthProvider {
        fn new() -> Self {
            Self {
                client: reqwest::Client::new(),
            }
        }
    }

    impl crate::endpoints::login::oauth::ExtractUserInfo for NoOpOAuthProvider {
        fn extract_user_info(
            &self,
            _data: &[hyper::body::Bytes],
        ) -> Result<UserInfo, crate::endpoints::login::oauth::UserInfoError> {
            unimplemented!("not used in tests")
        }
    }

    impl crate::endpoints::login::oauth::OAuthProvider for NoOpOAuthProvider {
        fn name(&self) -> OAuthProviderName {
            OAuthProviderName::Google
        }
        fn initialize_headers(&self, _request: &mut reqwest::Request) {}
        fn client(&self) -> &reqwest::Client {
            &self.client
        }
        fn user_info_endpoints(&self) -> Vec<&str> {
            vec![]
        }
        fn authz_code_flow_info(
            &self,
        ) -> Option<&crate::endpoints::login::oauth::OAuthProviderAuthorizationCodeInfo> {
            None
        }
        fn authz_code_pkce_flow_info(
            &self,
        ) -> Option<&crate::endpoints::login::oauth::OAuthProviderAuthorizationCodePkceInfo>
        {
            None
        }
        fn device_code_flow_info(
            &self,
        ) -> Option<&crate::endpoints::login::oauth::OAuthProviderDeviceInfo> {
            None
        }
        fn expires_in(&self) -> Option<u64> {
            None
        }
        fn default_scopes(&self) -> &[String] {
            &[]
        }
        fn supports_pkce(&self) -> bool {
            false
        }
    }

    /// Create a mock `OAuthClientStore` that returns a client with the given
    /// `client_id` and a single registered `redirect_uri`. This is needed by
    /// any test that exercises `authz_code_callback_op_inner`, which re-validates
    /// the redirect URI against the client before redirecting.
    fn mock_oauth_client_store_for_callback(
        client_id: TypedUuid<v_model::OAuthClientId>,
        redirect_uri: &str,
    ) -> Arc<MockOAuthClientStore> {
        let redirect_uri = redirect_uri.to_string();
        let mut store = MockOAuthClientStore::new();
        store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| {
                Ok(Some(OAuthClient {
                    id: client_id,
                    keys: vec![],
                    secrets: vec![],
                    redirect_uris: vec![OAuthClientRedirectUri {
                        id: TypedUuid::new_v4(),
                        oauth_client_id: client_id,
                        redirect_uri: redirect_uri.clone(),
                        created_at: Utc::now(),
                        deleted_at: None,
                    }],
                    created_at: Utc::now(),
                    deleted_at: None,
                }))
            });
        Arc::new(store)
    }

    #[tokio::test]
    async fn test_remote_provider_redirect_url() {
        let storage = MockStorage::new();
        let ctx = mock_context(Arc::new(storage)).await;

        let (challenge, _) = PkceCodeChallenge::new_random_sha256();
        let attempt = LoginAttempt {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::New,
            client_id: TypedUuid::new_v4(),
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some("ox_state".to_string()),
            pkce_challenge: Some("ox_challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let response = oauth_redirect_response(
            ctx.public_url(),
            &*ctx
                .get_oauth_provider(&OAuthProviderName::Google)
                .await
                .unwrap(),
            &attempt,
            Some(challenge.clone()),
        )
        .unwrap()
        .to_result()
        .unwrap();
        let headers = response.headers();

        let expected_location = format!(
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=google_web_client_id&state={}&code_challenge={}&code_challenge_method=S256&redirect_uri=https%3A%2F%2Ftest_public_url%2Flogin%2Foauth%2Fgoogle%2Fcode%2Fcallback&scope=openid+email+profile",
            attempt.id,
            challenge.as_str()
        );

        assert_eq!(
            expected_location,
            String::from_utf8(headers.get(LOCATION).unwrap().as_bytes().to_vec()).unwrap()
        );
        assert_eq!(
            format!(
                "{}; HttpOnly; SameSite=Lax; Secure; Path=/login/oauth/; Max-Age=600",
                attempt.id
            )
            .as_str(),
            String::from_utf8(headers.get(SET_COOKIE).unwrap().as_bytes().to_vec())
                .unwrap()
                .split_once('=')
                .unwrap()
                .1
        )
    }

    #[tokio::test]
    async fn test_csrf_check() {
        let id = TypedUuid::new_v4();

        let mut rq = hyper::Request::new(Empty::<()>::new());
        rq.headers_mut().insert(
            COOKIE,
            HeaderValue::from_str(&format!("{}={}", LOGIN_ATTEMPT_COOKIE, id)).unwrap(),
        );
        let with_valid_cookie = RequestInfo::new(
            &rq,
            std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 8888)),
        );
        let query = OAuthAuthzCodeReturnQuery {
            state: Some(id.to_string()),
            code: None,
            error: None,
        };
        assert_eq!(id, verify_csrf(&with_valid_cookie, &query).unwrap());

        let query = OAuthAuthzCodeReturnQuery {
            state: None,
            code: None,
            error: None,
        };
        assert_eq!(
            StatusCode::BAD_REQUEST,
            verify_csrf(&with_valid_cookie, &query)
                .unwrap_err()
                .status_code
        );

        let mut rq = hyper::Request::new(Empty::<()>::new());
        rq.headers_mut().insert(
            COOKIE,
            HeaderValue::from_str(&format!("{}={}", LOGIN_ATTEMPT_COOKIE, Uuid::new_v4())).unwrap(),
        );
        let with_invalid_cookie = RequestInfo::new(
            &rq,
            std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 8888)),
        );
        let query = OAuthAuthzCodeReturnQuery {
            state: Some(id.to_string()),
            code: None,
            error: None,
        };
        assert_eq!(
            StatusCode::BAD_REQUEST,
            verify_csrf(&with_invalid_cookie, &query)
                .unwrap_err()
                .status_code
        );

        let rq = hyper::Request::new(Empty::<()>::new());
        let with_missing_cookie = RequestInfo::new(
            &rq,
            std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 8888)),
        );
        let query = OAuthAuthzCodeReturnQuery {
            state: Some(id.to_string()),
            code: None,
            error: None,
        };
        assert_eq!(
            StatusCode::BAD_REQUEST,
            verify_csrf(&with_missing_cookie, &query)
                .unwrap_err()
                .status_code
        );
    }

    #[tokio::test]
    async fn test_callback_fails_when_not_in_new_state() {
        let invalid_states = [
            LoginAttemptState::Complete,
            LoginAttemptState::Failed,
            LoginAttemptState::RemoteAuthenticated,
        ];

        for state in invalid_states {
            let attempt_id = TypedUuid::new_v4();
            let attempt = LoginAttempt {
                id: attempt_id,
                attempt_state: state,
                client_id: TypedUuid::new_v4(),
                redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
                state: Some("ox_state".to_string()),
                pkce_challenge: Some("ox_challenge".to_string()),
                pkce_challenge_method: Some("S256".to_string()),
                authz_code: None,
                expires_at: None,
                error: None,
                provider: "google".to_string(),
                provider_pkce_verifier: Some("v_verifier".to_string()),
                provider_authz_code: None,
                provider_error: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                scope: String::new(),
                grant_type: "authorization_code".to_string(),
                device_code: None,
                provider_device_code: None,
                resource: None,
            };

            let mut storage = MockStorage::new();
            let mut attempt_store = MockLoginAttemptStore::new();
            attempt_store
                .expect_get()
                .with(eq(attempt.id))
                .returning(move |_| Ok(Some(attempt.clone())));
            storage.login_attempt_store = Some(Arc::new(attempt_store));

            let ctx = mock_context(Arc::new(storage)).await;
            let err = authz_code_callback_op_inner(
                &ctx,
                &attempt_id,
                Some("remote-code".to_string()),
                None,
            )
            .await;

            assert_eq!(StatusCode::UNAUTHORIZED, err.unwrap_err().status_code);
        }
    }

    #[tokio::test]
    async fn test_callback_fails_when_error_is_passed() {
        let attempt_id = TypedUuid::new_v4();
        let client_id = TypedUuid::new_v4();
        let attempt = LoginAttempt {
            id: attempt_id,
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some("ox_state".to_string()),
            pkce_challenge: Some("ox_challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let mut attempt_store = MockLoginAttemptStore::new();
        let original_attempt = attempt.clone();
        attempt_store
            .expect_get()
            .with(eq(attempt.id))
            .returning(move |_| Ok(Some(original_attempt.clone())));

        attempt_store
            .expect_update_if_state()
            .withf(|attempt, expected| {
                attempt.attempt_state == LoginAttemptState::Failed
                    && *expected == LoginAttemptState::New
            })
            .returning(move |arg, _| {
                let mut returned = attempt.clone();
                returned.attempt_state = arg.attempt_state;
                returned.authz_code = arg.authz_code;
                returned.error = arg.error;
                Ok(returned)
            });

        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        storage.oauth_client_store = Some(mock_oauth_client_store_for_callback(
            client_id,
            "https://test.oxeng.dev/callback",
        ));
        let ctx = mock_context(Arc::new(storage)).await;

        let location = authz_code_callback_op_inner(
            &ctx,
            &attempt_id,
            Some("remote-code".to_string()),
            Some("not_access_denied".to_string()),
        )
        .await
        .unwrap();

        assert_eq!(
            "https://test.oxeng.dev/callback?state=ox_state&error=server_error&iss=https%3A%2F%2Ftest_public_url".to_string(),
            location
        );
    }

    #[tokio::test]
    async fn test_callback_forwards_access_denied() {
        let attempt_id = TypedUuid::new_v4();
        let client_id = TypedUuid::new_v4();
        let attempt = LoginAttempt {
            id: attempt_id,
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some("ox_state".to_string()),
            pkce_challenge: Some("ox_challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let mut attempt_store = MockLoginAttemptStore::new();
        let original_attempt = attempt.clone();
        attempt_store
            .expect_get()
            .with(eq(attempt.id))
            .returning(move |_| Ok(Some(original_attempt.clone())));

        attempt_store
            .expect_update_if_state()
            .withf(|attempt, expected| {
                attempt.attempt_state == LoginAttemptState::Failed
                    && *expected == LoginAttemptState::New
            })
            .returning(move |arg, _| {
                let mut returned = attempt.clone();
                returned.attempt_state = arg.attempt_state;
                returned.authz_code = arg.authz_code;
                returned.error = arg.error;
                Ok(returned)
            });

        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        storage.oauth_client_store = Some(mock_oauth_client_store_for_callback(
            client_id,
            "https://test.oxeng.dev/callback",
        ));
        let ctx = mock_context(Arc::new(storage)).await;

        let location = authz_code_callback_op_inner(
            &ctx,
            &attempt_id,
            Some("remote-code".to_string()),
            Some("access_denied".to_string()),
        )
        .await
        .unwrap();

        assert_eq!(
            "https://test.oxeng.dev/callback?state=ox_state&error=access_denied&iss=https%3A%2F%2Ftest_public_url".to_string(),
            location
        );
    }

    #[tokio::test]
    async fn test_handles_callback_with_code() {
        let attempt_id = TypedUuid::new_v4();
        let client_id = TypedUuid::new_v4();
        let attempt = LoginAttempt {
            id: attempt_id,
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some("ox_state".to_string()),
            pkce_challenge: Some("ox_challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let mut attempt_store = MockLoginAttemptStore::new();
        let original_attempt = attempt.clone();
        attempt_store
            .expect_get()
            .with(eq(attempt.id))
            .returning(move |_| Ok(Some(original_attempt.clone())));

        let extracted_code = Arc::new(Mutex::new(None));
        let extractor = extracted_code.clone();
        attempt_store
            .expect_update_if_state()
            .withf(|attempt, expected| {
                attempt.attempt_state == LoginAttemptState::RemoteAuthenticated
                    && *expected == LoginAttemptState::New
            })
            .returning(move |arg, _| {
                let mut returned = attempt.clone();
                returned.attempt_state = arg.attempt_state;
                returned.authz_code = arg.authz_code;
                *extractor.lock().unwrap() = returned.authz_code.clone();
                Ok(returned)
            });

        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        storage.oauth_client_store = Some(mock_oauth_client_store_for_callback(
            client_id,
            "https://test.oxeng.dev/callback",
        ));
        let ctx = mock_context(Arc::new(storage)).await;

        let location =
            authz_code_callback_op_inner(&ctx, &attempt_id, Some("remote-code".to_string()), None)
                .await
                .unwrap();

        let lock = extracted_code.lock();
        assert_eq!(
            format!(
                "https://test.oxeng.dev/callback?state=ox_state&code={}&iss=https%3A%2F%2Ftest_public_url",
                lock.unwrap().as_ref().unwrap()
            ),
            location
        );
    }

    #[tokio::test]
    async fn test_login_attempt_verification() {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let attempt = LoginAttempt {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::RemoteAuthenticated,
            client_id: TypedUuid::new_v4(),
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some("ox_state".to_string()),
            pkce_challenge: Some(challenge.as_str().to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: Some(Utc::now().add(TimeDelta::try_seconds(60).unwrap())),
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let bad_client_id = LoginAttempt {
            client_id: TypedUuid::new_v4(),
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Invalid client id")),
            verify_login_attempt(
                bad_client_id.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let bad_redirect_uri = LoginAttempt {
            redirect_uri: Some("https://bad.oxeng.dev/callback".to_string()),
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Invalid redirect uri")),
            verify_login_attempt(
                bad_redirect_uri.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let unconfirmed_state = LoginAttempt {
            attempt_state: LoginAttemptState::New,
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                Some("Grant is in an invalid state")
            ),
            verify_login_attempt(
                unconfirmed_state.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let already_used_state = LoginAttempt {
            attempt_state: LoginAttemptState::Complete,
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                Some("Grant is in an invalid state")
            ),
            verify_login_attempt(
                already_used_state.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let failed_state = LoginAttempt {
            attempt_state: LoginAttemptState::Failed,
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                Some("Grant is in an invalid state")
            ),
            verify_login_attempt(
                failed_state.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let expired = LoginAttempt {
            expires_at: Some(Utc::now()),
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Grant has expired")),
            verify_login_attempt(
                expired.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        // Verify that a login attempt with no stored PKCE challenge is rejected.
        // PKCE is mandatory, so a missing challenge means the attempt is invalid.
        let missing_challenge = LoginAttempt {
            pkce_challenge: None,
            pkce_challenge_method: None,
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(
                OAuthErrorCode::InvalidGrant,
                Some("Login attempt is missing a PKCE challenge")
            ),
            verify_login_attempt(
                missing_challenge.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        let invalid_pkce = LoginAttempt {
            pkce_challenge: Some("no-the-correct-value".to_string()),
            ..attempt.clone()
        };

        assert_eq!(
            OAuthErrorResponse::new(OAuthErrorCode::InvalidGrant, Some("Invalid pkce verifier")),
            verify_login_attempt(
                invalid_pkce.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap_err()
        );

        assert_eq!(
            attempt.id,
            verify_login_attempt(
                attempt.clone(),
                attempt.client_id,
                attempt.redirect_uri.as_deref().unwrap(),
                verifier.secret().as_str(),
            )
            .unwrap()
            .id
        );
    }

    #[test]
    fn test_login_attempt_cookie_has_path() {
        let cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);

        assert_eq!(cookie.path(), Some(super::LOGIN_ATTEMPT_COOKIE_PATH));
    }

    #[test]
    fn test_login_attempt_cookie_is_http_only() {
        let cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);

        assert_eq!(cookie.http_only(), Some(true));
    }

    #[test]
    fn test_login_attempt_cookie_is_same_site_lax() {
        let cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);

        assert_eq!(cookie.same_site(), Some(cookie::SameSite::Lax));
    }

    #[test]
    fn test_login_attempt_cookie_is_secure_for_https() {
        let https_cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);
        assert_eq!(https_cookie.secure(), Some(true));

        let http_cookie =
            super::build_login_attempt_cookie("test-attempt-id", "http://localhost", 600);
        assert_eq!(http_cookie.secure(), Some(false));
    }

    #[test]
    fn test_login_attempt_clear_cookie_has_same_path() {
        // The clear cookie must use the same Path as the set cookie,
        // otherwise browsers won't clear it.
        let set_cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);
        let clear_cookie = super::build_login_attempt_cookie("", "https://example.com", 0);

        assert_eq!(set_cookie.path(), clear_cookie.path());
        assert_eq!(
            clear_cookie.max_age(),
            Some(cookie::time::Duration::seconds(0))
        );
    }

    #[test]
    fn test_login_attempt_clear_cookie_matches_set_properties() {
        // The clearing cookie must carry the same attributes as the set cookie
        // (aside from an empty value and a zero Max-Age) so that browsers match
        // and remove it.
        let set_cookie =
            super::build_login_attempt_cookie("test-attempt-id", "https://example.com", 600);
        let clear_cookie = super::build_login_attempt_clear_cookie(
            super::LOGIN_ATTEMPT_COOKIE_PATH,
            "https://example.com",
        );

        assert_eq!(set_cookie.path(), clear_cookie.path());
        assert_eq!(set_cookie.http_only(), clear_cookie.http_only());
        assert_eq!(set_cookie.same_site(), clear_cookie.same_site());
        assert_eq!(set_cookie.secure(), clear_cookie.secure());
        assert_eq!(clear_cookie.value(), "");
        assert_eq!(
            clear_cookie.max_age(),
            Some(cookie::time::Duration::seconds(0))
        );
    }

    #[test]
    fn test_login_attempt_clear_cookies_cover_all_paths() {
        // Every path a login attempt cookie may have been issued under must be
        // cleared so stale cookies from previous settings are destroyed.
        let headers = super::login_attempt_clear_cookies("https://example.com").unwrap();
        assert_eq!(headers.len(), super::LOGIN_ATTEMPT_COOKIE_PATHS.len());

        let rendered: Vec<String> = headers
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();

        for path in super::LOGIN_ATTEMPT_COOKIE_PATHS {
            assert!(
                rendered.iter().any(|header| {
                    header.contains(&format!("Path={}", path)) && header.contains("Max-Age=0")
                }),
                "expected a clearing cookie for path {path}, got {rendered:?}"
            );
        }
    }

    #[test]
    fn test_csrf_ignores_stale_cookies() {
        // A client may present a stale login attempt cookie alongside the
        // current one. The CSRF check must honour the cookie whose value
        // matches the state and ignore the stale cookie, regardless of order.
        let id = TypedUuid::new_v4();
        let stale = Uuid::new_v4();

        let query = OAuthAuthzCodeReturnQuery {
            state: Some(id.to_string()),
            code: None,
            error: None,
        };

        for header in [
            format!("{LOGIN_ATTEMPT_COOKIE}={stale}; {LOGIN_ATTEMPT_COOKIE}={id}"),
            format!("{LOGIN_ATTEMPT_COOKIE}={id}; {LOGIN_ATTEMPT_COOKIE}={stale}"),
        ] {
            let mut rq = hyper::Request::new(Empty::<()>::new());
            rq.headers_mut()
                .insert(COOKIE, HeaderValue::from_str(&header).unwrap());
            let request = RequestInfo::new(
                &rq,
                std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 8888)),
            );

            assert_eq!(id, verify_csrf(&request, &query).unwrap());
        }
    }

    #[test]
    fn test_valid_response_type_is_accepted() {
        assert!(super::validate_response_type(Some("code")).is_ok());
    }

    #[test]
    fn test_invalid_response_type_is_rejected() {
        let err = super::validate_response_type(Some("token")).unwrap_err();
        assert_eq!(err.error, OAuthErrorCode::UnsupportedResponseType);
    }

    #[test]
    fn test_empty_response_type_is_rejected() {
        assert!(super::validate_response_type(Some("")).is_err());
    }

    #[test]
    fn test_response_type_rejects_similar_values() {
        assert!(super::validate_response_type(Some("Code")).is_err());
        assert!(super::validate_response_type(Some("CODE")).is_err());
        assert!(super::validate_response_type(Some("code ")).is_err());
        assert!(super::validate_response_type(Some("token")).is_err());
        assert!(super::validate_response_type(Some("code token")).is_err());
    }

    #[test]
    fn test_code_challenge_rejects_invalid_base64() {
        // Contains characters not valid in base64url (e.g. `!` and `@`)
        let err = super::validate_code_challenge(Some("not!valid@base64")).unwrap_err();
        assert_eq!(err.error, OAuthErrorCode::InvalidRequest);
    }

    #[test]
    fn test_code_challenge_rejects_incorrect_length() {
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
        // Valid base64url but decodes to 16 bytes instead of the required 32
        let short = BASE64_URL_SAFE_NO_PAD.encode([0u8; 16]);
        let err = super::validate_code_challenge(Some(&short)).unwrap_err();
        assert_eq!(err.error, OAuthErrorCode::InvalidRequest);
    }

    #[test]
    fn test_code_challenge_accepts_valid_input() {
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
        let short = BASE64_URL_SAFE_NO_PAD.encode([0u8; 32]);
        assert!(super::validate_code_challenge(Some(&short)).is_ok());
    }

    /// Create a mock context and ApiUserInfo for `should_provide_idp_token` tests.
    async fn mock_should_provide_idp_token_ctx(
        user_permissions: Vec<VPermission>,
    ) -> (VContext<VPermission>, ApiUserInfo<VPermission>) {
        let mut access_group_store = MockAccessGroupStore::new();
        access_group_store
            .expect_list()
            .returning(|_, _| Ok(vec![]));

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(access_group_store));

        let ctx = mock_context(Arc::new(storage)).await;
        let info = ApiUserInfo {
            user: ApiUser {
                id: TypedUuid::new_v4(),
                permissions: user_permissions.into(),
                groups: Default::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            },
            email: None,
            providers: vec![],
        };
        (ctx, info)
    }

    #[tokio::test]
    async fn test_should_provide_idp_token_returns_true_when_requested_and_permitted() {
        let (ctx, info) =
            mock_should_provide_idp_token_ctx(vec![VPermission::RetrieveRemoteAccessToken]).await;
        let result = should_provide_idp_token(&ctx, true, &info).await;
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_should_provide_idp_token_returns_false_when_not_requested() {
        let (ctx, info) =
            mock_should_provide_idp_token_ctx(vec![VPermission::RetrieveRemoteAccessToken]).await;

        // Even with the permission, if not requested the token is not returned
        let result = should_provide_idp_token(&ctx, false, &info).await;
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_should_provide_idp_token_returns_false_when_permission_missing() {
        // User has some permissions but not RetrieveRemoteAccessToken
        let (ctx, info) = mock_should_provide_idp_token_ctx(vec![VPermission::CreateApiUser]).await;
        let result = should_provide_idp_token(&ctx, true, &info).await;
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_should_provide_idp_token_returns_false_when_no_permissions() {
        let (ctx, info) = mock_should_provide_idp_token_ctx(vec![]).await;
        let result = should_provide_idp_token(&ctx, true, &info).await;
        assert!(!result.unwrap());
    }

    /// Set up mock storage for `complete_exchange` tests. The registered user will
    /// have the given `user_permissions`.
    fn mock_exchange_storage(user_permissions: Vec<VPermission>) -> MockStorage {
        // ApiUserProviderStore: list returns empty (new user), upsert returns a provider
        let mut provider_store = MockApiUserProviderStore::new();
        provider_store
            .expect_list()
            .returning(move |_, _| Ok(vec![]));
        provider_store
            .expect_upsert()
            .returning(move |p: NewApiUserProvider| {
                Ok(ApiUserProvider {
                    id: p.id,
                    user_id: p.user_id,
                    provider: p.provider,
                    provider_id: p.provider_id,
                    emails: p.emails,
                    display_names: p.display_names,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    deleted_at: None,
                })
            });

        let mut user_store = MockApiUserStore::new();
        user_store
            .expect_create()
            .returning(move |u: NewApiUser<VPermission>| {
                Ok(ApiUserInfo {
                    user: ApiUser {
                        id: u.id,
                        permissions: user_permissions.clone().into(),
                        groups: u.groups,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                        deleted_at: None,
                        generation: 0,
                    },
                    email: None,
                    providers: vec![],
                })
            });

        // MapperStore: list returns empty (no mappers configured)
        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_list().returning(|_, _| Ok(vec![]));

        // AccessTokenStore: upsert returns a token
        let mut access_token_store = MockAccessTokenStore::new();
        access_token_store.expect_upsert().returning(|token| {
            Ok(AccessToken {
                id: token.id,
                user_id: token.user_id,
                revoked_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
        });

        // AccessGroupStore: list returns empty (no groups configured)
        let mut access_group_store = MockAccessGroupStore::new();
        access_group_store
            .expect_list()
            .returning(|_, _| Ok(vec![]));

        let mut storage = MockStorage::new();
        storage.api_user_provider_store = Some(Arc::new(provider_store));
        storage.api_user_store = Some(Arc::new(user_store));
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.access_token_store = Some(Arc::new(access_token_store));
        storage.access_group_store = Some(Arc::new(access_group_store));
        storage
    }

    fn mock_user_info_with_idp_token() -> UserInfo {
        UserInfo {
            external_id: ExternalUserId::Google("test-google-id".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: Some("Test User".to_string()),
            idp_token: Some(SecretBox::from("secret-upstream-token")),
        }
    }

    fn mock_completed_attempt() -> LoginAttempt {
        LoginAttempt {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::Complete,
            client_id: TypedUuid::new_v4(),
            redirect_uri: Some("https://example.com/callback".to_string()),
            state: Some("test-state".to_string()),
            pkce_challenge: Some("test-challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: Some("test-code".to_string()),
            expires_at: Some(Utc::now().add(TimeDelta::try_seconds(300).unwrap())),
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: None,
            provider_authz_code: Some("remote-code".to_string()),
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: "user:info:r".to_string(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        }
    }

    /// Upstream tokens as returned by a provider that issues a refresh token.
    fn mock_upstream_tokens() -> UpstreamTokens {
        UpstreamTokens {
            access_token: Some(SecretBox::from("secret-upstream-token")),
            refresh_token: Some(SecretBox::from("secret-upstream-refresh-token")),
        }
    }

    #[tokio::test]
    async fn test_exchange_returns_idp_token_when_requested_and_permitted() {
        let storage = mock_exchange_storage(vec![
            VPermission::CreateAccessToken,
            VPermission::RetrieveRemoteAccessToken,
        ]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt();
        let info = mock_user_info_with_idp_token();
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: true,
            },
            mock_upstream_tokens(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.idp_token,
            Some("secret-upstream-token".to_string()),
            "IdP token must be returned when requested and user has RetrieveRemoteAccessToken"
        );
    }

    #[tokio::test]
    async fn test_exchange_returns_idp_refresh_token_when_requested_and_permitted() {
        let storage = mock_exchange_storage(vec![
            VPermission::CreateAccessToken,
            VPermission::RetrieveRemoteAccessToken,
        ]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt();
        let info = mock_user_info_with_idp_token();
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: true,
            },
            mock_upstream_tokens(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.idp_refresh_token,
            Some("secret-upstream-refresh-token".to_string()),
            "IdP refresh token must be returned alongside the IdP token when permitted"
        );
    }

    #[tokio::test]
    async fn test_exchange_omits_idp_refresh_token_when_provider_issues_none() {
        let storage = mock_exchange_storage(vec![
            VPermission::CreateAccessToken,
            VPermission::RetrieveRemoteAccessToken,
        ]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt();
        let info = mock_user_info_with_idp_token();
        let provider = NoOpOAuthProvider::new();

        // A provider that does not issue refresh tokens leaves the field unset.
        let upstream = UpstreamTokens {
            access_token: Some(SecretBox::from("secret-upstream-token")),
            refresh_token: None,
        };

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: true,
            },
            upstream,
        )
        .await
        .unwrap();

        assert_eq!(
            response.idp_token,
            Some("secret-upstream-token".to_string())
        );
        assert_eq!(
            response.idp_refresh_token, None,
            "No refresh token should be returned when the provider did not issue one"
        );
    }

    #[tokio::test]
    async fn test_exchange_omits_idp_token_when_permission_missing() {
        let storage = mock_exchange_storage(vec![
            VPermission::CreateAccessToken,
            // Notably missing: VPermission::RetrieveRemoteAccessToken
        ]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt();
        let info = mock_user_info_with_idp_token();
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: true,
            },
            mock_upstream_tokens(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.idp_token, None,
            "IdP token must NOT be returned when user lacks RetrieveRemoteAccessToken"
        );
        assert_eq!(
            response.idp_refresh_token, None,
            "IdP refresh token must NOT be returned when user lacks RetrieveRemoteAccessToken"
        );
    }

    /// Verifies that the `state` parameter survives the authorization code flow
    /// round trip without modification, as required by RFC 6749 §4.1.1. The
    /// authorization server MUST return the exact `state` value that the client
    /// originally provided. This test uses a state value containing characters
    /// that require percent-encoding (`+`, `/`, spaces, `&`, `=`) to ensure
    /// they are encoded exactly once in the final redirect URL and decoded back
    /// to the original value by standard URL parsing.
    #[tokio::test]
    async fn test_state_roundtrip_preserves_special_characters() {
        let attempt_id = TypedUuid::new_v4();
        let client_id = TypedUuid::new_v4();
        let original_state = "random+state/with spaces&special=chars";

        // State is now stored as-is (no pre-encoding). callback_url() handles
        // percent-encoding when building the redirect URL.
        let attempt = LoginAttempt {
            id: attempt_id,
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri: Some("https://test.oxeng.dev/callback".to_string()),
            state: Some(original_state.to_string()),
            pkce_challenge: Some("ox_challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: Some("v_verifier".to_string()),
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: String::new(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let mut attempt_store = MockLoginAttemptStore::new();
        let original_attempt = attempt.clone();
        attempt_store
            .expect_get()
            .with(eq(attempt.id))
            .returning(move |_| Ok(Some(original_attempt.clone())));

        attempt_store
            .expect_update_if_state()
            .withf(|attempt, expected| {
                attempt.attempt_state == LoginAttemptState::RemoteAuthenticated
                    && *expected == LoginAttemptState::New
            })
            .returning(move |arg, _| {
                let mut returned = attempt.clone();
                returned.attempt_state = arg.attempt_state;
                returned.authz_code = arg.authz_code;
                Ok(returned)
            });

        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        storage.oauth_client_store = Some(mock_oauth_client_store_for_callback(
            client_id,
            "https://test.oxeng.dev/callback",
        ));
        let ctx = mock_context(Arc::new(storage)).await;

        let location =
            authz_code_callback_op_inner(&ctx, &attempt_id, Some("remote-code".to_string()), None)
                .await
                .unwrap();

        let url = url::Url::parse(&location).unwrap();
        let returned_state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state parameter must be present in callback URL");

        // RFC 6749 §4.1.1: the state value MUST be returned to the client
        // unmodified. The client sent `original_state`, so it should get back
        // exactly `original_state` after URL decoding.
        assert_eq!(
            original_state, returned_state,
            "RFC 6749 §4.1.1 requires the state parameter to be returned unmodified. \
             The client sent {:?} but received {:?}.",
            original_state, returned_state,
        );
    }

    /// RFC 6749 §5.1 requires the token response to include a `scope` parameter
    /// when the issued scope differs from what the client requested, and recommends
    /// it in all cases. The token response should echo back the scope that was
    /// granted so clients can verify what permissions they received.
    #[tokio::test]
    async fn test_exchange_response_includes_scope() {
        let storage = mock_exchange_storage(vec![VPermission::CreateAccessToken]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt(); // scope = "user:info:r"
        let info = UserInfo {
            external_id: ExternalUserId::Google("test-google-id".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: Some("Test User".to_string()),
            idp_token: None,
        };

        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: false,
            },
            UpstreamTokens::default(),
        )
        .await
        .unwrap();

        // Serialize the response to JSON and check for a "scope" field.
        // Per RFC 6749 §5.1, the authorization server SHOULD include the scope
        // in the token response, and MUST include it if it differs from what
        // the client requested.
        let json = serde_json::to_value(&response).unwrap();
        assert!(
            json.get("scope").is_some(),
            "Token response must include a 'scope' field per RFC 6749 §5.1. \
             The login attempt had scope {:?} but the response was: {}",
            attempt.scope,
            serde_json::to_string_pretty(&json).unwrap(),
        );
    }

    #[tokio::test]
    async fn test_exchange_omits_idp_token_when_not_requested() {
        let storage = mock_exchange_storage(vec![
            VPermission::CreateAccessToken,
            VPermission::RetrieveRemoteAccessToken,
        ]);
        let ctx = mock_context(Arc::new(storage)).await;
        let attempt = mock_completed_attempt();
        let info = mock_user_info_with_idp_token();
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: false,
            },
            mock_upstream_tokens(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.idp_token, None,
            "IdP token must NOT be returned when not requested, even with permission"
        );
        assert_eq!(
            response.idp_refresh_token, None,
            "IdP refresh token must NOT be returned when not requested, even with permission"
        );
    }

    /// The OAuth callback (`authz_code_callback_op_inner`) redirects the user to
    /// the `redirect_uri` stored in the login attempt without re-validating it
    /// against the OAuth client's currently registered redirect URIs. This means
    /// that if a redirect URI is removed from the client between the authorization
    /// request and the callback, the redirect still proceeds to the now-deregistered
    /// URI (a TOCTOU gap). The callback should re-validate the redirect URI before
    /// using it.
    #[tokio::test]
    async fn test_callback_revalidates_redirect_uri() {
        let client_id = TypedUuid::new_v4();
        // The login attempt was created with a redirect_uri that was valid at the
        // time, but has since been removed from the client's allowed list.
        let deregistered_uri = "https://formerly-valid.example.com/callback";

        let attempt_id = TypedUuid::new_v4();
        let attempt = LoginAttempt {
            id: attempt_id,
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri: Some(deregistered_uri.to_string()),
            state: Some("test-state".to_string()),
            pkce_challenge: Some("test-challenge".to_string()),
            pkce_challenge_method: Some("S256".to_string()),
            authz_code: None,
            expires_at: None,
            error: None,
            provider: "google".to_string(),
            provider_pkce_verifier: None,
            provider_authz_code: None,
            provider_error: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            scope: "user:info:r".to_string(),
            grant_type: "authorization_code".to_string(),
            device_code: None,
            provider_device_code: None,
            resource: None,
        };

        let mut attempt_store = MockLoginAttemptStore::new();
        let original_attempt = attempt.clone();
        attempt_store
            .expect_get()
            .with(eq(attempt_id))
            .returning(move |_| Ok(Some(original_attempt.clone())));

        attempt_store
            .expect_update_if_state()
            .withf(|attempt, expected| {
                attempt.attempt_state == LoginAttemptState::RemoteAuthenticated
                    && *expected == LoginAttemptState::New
            })
            .returning(move |arg, _| {
                let mut returned = attempt.clone();
                returned.attempt_state = arg.attempt_state;
                returned.authz_code = arg.authz_code;
                Ok(returned)
            });

        // Configure the OAuth client with NO registered redirect URIs,
        // simulating that the URI was removed after the login attempt
        // was created.
        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| {
                Ok(Some(OAuthClient {
                    id: client_id,
                    keys: vec![],
                    secrets: vec![],
                    redirect_uris: vec![], // No registered URIs
                    created_at: Utc::now(),
                    deleted_at: None,
                }))
            });

        let mut storage = MockStorage::new();
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        storage.oauth_client_store = Some(Arc::new(client_store));
        let ctx = mock_context(Arc::new(storage)).await;

        // The callback should reject the request because the redirect URI is no
        // longer registered on the OAuth client.
        let err = authz_code_callback_op_inner(
            &ctx,
            &attempt_id,
            Some("remote-code".to_string()),
            None,
        )
        .await
        .expect_err(
            "Callback should fail when the redirect URI is no longer registered on the client",
        );

        assert_eq!(
            err.status_code,
            StatusCode::UNAUTHORIZED,
            "Expected 401 when redirect URI is deregistered, got {}",
            err.status_code,
        );
    }

    /// When a login attempt has no scope (`None`), the minted JWT must have
    /// `scp: ""` (empty string) which the caller-resolution layer interprets as
    /// `BasePermissions::Restricted` with an empty permission set (no permissions).
    #[tokio::test]
    async fn test_null_scope_produces_no_permission_token() {
        let storage = mock_exchange_storage(vec![VPermission::CreateAccessToken]);
        let ctx = mock_context(Arc::new(storage)).await;

        let mut attempt = mock_completed_attempt();
        attempt.scope = String::new();

        let info = UserInfo {
            external_id: ExternalUserId::Google("test-google-id".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: Some("Test User".to_string()),
            idp_token: None,
        };
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: false,
            },
            UpstreamTokens::default(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.scope, "",
            "Exchange response scope must be empty when the login attempt has no scope",
        );

        let jwt = Jwt::<UserClaims>::new(&ctx, &response.access_token)
            .await
            .expect("JWT should decode successfully");

        assert_eq!(
            jwt.claims.scp,
            Vec::<String>::new(),
            "JWT scp claim must be an empty list (implying no permissions) when no scope was requested",
        );
    }

    /// When a login attempt specifies the special `"full"` scope, the minted JWT
    /// must carry `scp: "full"` which the caller-resolution layer interprets as
    /// `BasePermissions::Full` (all permissions).
    #[tokio::test]
    async fn test_full_scope_produces_full_permission_token() {
        let storage = mock_exchange_storage(vec![VPermission::CreateAccessToken]);
        let ctx = mock_context(Arc::new(storage)).await;

        let mut attempt = mock_completed_attempt();
        attempt.scope = "full".to_string();

        let info = UserInfo {
            external_id: ExternalUserId::Google("test-google-id".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: Some("Test User".to_string()),
            idp_token: None,
        };
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: false,
            },
            UpstreamTokens::default(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.scope, "full",
            "Exchange response must echo back the full scope",
        );

        let jwt = Jwt::<UserClaims>::new(&ctx, &response.access_token)
            .await
            .expect("JWT should decode successfully");

        assert_eq!(
            jwt.claims.scp,
            vec!["full".to_string()],
            "JWT scp claim must contain 'full' when the full scope was requested",
        );
    }

    /// When a login attempt specifies an explicit scope, the minted JWT must
    /// carry that scope in the `scp` claim so that caller resolution treats it
    /// as `BasePermissions::Restricted`.
    #[tokio::test]
    async fn test_explicit_scope_produces_restricted_token() {
        let storage = mock_exchange_storage(vec![VPermission::CreateAccessToken]);
        let ctx = mock_context(Arc::new(storage)).await;

        let mut attempt = mock_completed_attempt();
        attempt.scope = "user:info:r".to_string();

        let info = UserInfo {
            external_id: ExternalUserId::Google("test-google-id".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: Some("Test User".to_string()),
            idp_token: None,
        };
        let provider = NoOpOAuthProvider::new();

        let response = complete_exchange(
            &ctx,
            info,
            &provider,
            &attempt,
            Issuance::Api {
                request_idp_token: false,
            },
            UpstreamTokens::default(),
        )
        .await
        .unwrap();

        assert_eq!(
            response.scope, "user:info:r",
            "Exchange response must echo back the explicit scope",
        );

        let jwt = Jwt::<UserClaims>::new(&ctx, &response.access_token)
            .await
            .expect("JWT should decode successfully");

        assert_eq!(
            jwt.claims.scp,
            vec!["user:info:r".to_string()],
            "JWT scp claim must contain the requested scope when one was provided",
        );
    }

    /// A provider's code exchange endpoint only accepts the authorization code grant.
    #[test]
    fn test_exchange_checks_grant_type() {
        let body = |grant_type: &str| OAuthAuthzCodeExchangeBody {
            redirect_uri: "https://client/callback".to_string(),
            grant_type: grant_type.to_string(),
            code: "code".to_string(),
            code_verifier: "verifier".to_string(),
            resource: None,
        };

        assert_eq!(
            OAuthErrorCode::UnsupportedGrantType,
            AuthorizationCodeRequest::try_from(body("not_authorization_code"))
                .unwrap_err()
                .error
        );
        assert_eq!(
            "code",
            AuthorizationCodeRequest::try_from(body("authorization_code"))
                .unwrap()
                .code
        );
    }
    /// Only the public client a provider's PKCE flow is configured with may exchange a code
    /// without a secret. A confidential client on the same provider still needs its secret.
    #[tokio::test]
    async fn test_exchange_requires_secret_except_for_the_public_client() {
        let (mut ctx, client, _) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();

        let provider = ctx
            .get_oauth_provider(&OAuthProviderName::Google)
            .await
            .unwrap();

        // The provider factory picks a fresh proxy client id each time it runs, so this instance
        // is kept for both reading the id and performing the exchanges
        let pkce_provider = ctx
            .get_oauth_provider(&OAuthProviderName::Zendesk)
            .await
            .unwrap();
        let public_client_id = pkce_provider.authz_code_pkce_flow_info().unwrap().client_id;
        let public_client = OAuthClient {
            id: public_client_id,
            ..client.clone()
        };

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));
        client_store
            .expect_get()
            .with(eq(public_client_id), eq(false))
            .returning(move |_, _| Ok(Some(public_client.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        ctx.set_storage(Arc::new(storage));

        async fn exchange_without_secret(
            ctx: &VContext<VPermission>,
            provider: &dyn OAuthProvider,
            client_id: TypedUuid<OAuthClientId>,
            redirect_uri: &str,
        ) -> Result<OAuthClient, OAuthErrorResponse> {
            CodeExchangeCredentials::Public(PublicClient::new(client_id))
                .authenticate(ctx, provider, redirect_uri)
                .await
        }

        // 1. A provider without a public client always requires a secret
        let refused = exchange_without_secret(&ctx, &*provider, client_id, &redirect_uri)
            .await
            .unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidClient, refused.error);
        assert_eq!(
            Some("Client secret required".to_string()),
            refused.error_description
        );

        // 2. A confidential client on a provider that has a public client still requires its
        // secret. Only the configured public client is exempt.
        assert_eq!(
            Some("Client secret required".to_string()),
            exchange_without_secret(&ctx, &*pkce_provider, client_id, &redirect_uri)
                .await
                .unwrap_err()
                .error_description
        );

        // 3. The configured public client may omit its secret
        assert_eq!(
            public_client_id,
            exchange_without_secret(&ctx, &*pkce_provider, public_client_id, &redirect_uri)
                .await
                .unwrap()
                .id
        );
    }

    /// A client that fails to authenticate with a secret from the basic Authorization header is
    /// answered with 401, and one that sent its secret in the body is answered with 400.
    #[tokio::test]
    async fn failed_header_secrets_are_unauthorized() {
        let (mut ctx, client, _) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .returning(move |_, _| Ok(Some(client.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        ctx.set_storage(Arc::new(storage));

        let provider = ctx
            .get_oauth_provider(&OAuthProviderName::Google)
            .await
            .unwrap();

        for (source, status) in [
            (SecretSource::AuthorizationHeader, StatusCode::UNAUTHORIZED),
            (SecretSource::Body, StatusCode::BAD_REQUEST),
        ] {
            let refused = CodeExchangeCredentials::Secret(ClientSecret::new(
                client_id,
                "wrong".to_string().into(),
                source,
            ))
            .authenticate(&ctx, &*provider, &redirect_uri)
            .await
            .err()
            .unwrap();
            assert_eq!(OAuthErrorCode::InvalidClient, refused.error);
            assert_eq!(status, refused.status_code().as_status());
        }
    }

    /// An authorization code exchange accepts a secret or a client id, and refuses a client
    /// assertion even one that names a registered client.
    #[test]
    fn code_exchanges_accept_secrets_and_client_ids() {
        let client_id = TypedUuid::new_v4();
        let accepted = |credentials| CodeExchangeCredentials::try_from(credentials).is_ok();

        assert!(accepted(Some(ClientCredentials::Secret(
            ClientSecret::new(client_id, "secret".to_string().into(), SecretSource::Body,)
        ))));
        assert!(accepted(Some(ClientCredentials::Public(
            PublicClient::new(client_id)
        ))));

        for credentials in [
            Some(ClientCredentials::Assertion(ClientAssertion::new(
                Some(client_id),
                "assertion".to_string(),
            ))),
            None,
        ] {
            assert_eq!(
                OAuthErrorCode::InvalidClient,
                CodeExchangeCredentials::try_from(credentials)
                    .err()
                    .unwrap()
                    .error
            );
        }
    }

    fn authorization_query(
        client_id: TypedUuid<OAuthClientId>,
        redirect_uri: &str,
    ) -> super::AuthorizationQueryForm {
        super::AuthorizationQueryForm {
            client_id,
            redirect_uri: Some(redirect_uri.to_string()),
            response_type: Some("code".to_string()),
            state: Some("client state".to_string()),
            scope: None,
            code_challenge: Some(
                PkceCodeChallenge::new_random_sha256()
                    .0
                    .as_str()
                    .to_string(),
            ),
            code_challenge_method: Some("S256".to_string()),
            resource: None,
        }
    }

    /// A client that relies on PKCE for CSRF protection may omit the state (OAuth 2.1 §4.1.1).
    #[test]
    fn authorization_requests_may_omit_the_state() {
        let request =
            super::AuthorizationRequest::parse::<VPermission>(super::AuthorizationQueryForm {
                state: None,
                ..authorization_query(TypedUuid::new_v4(), "https://example.com/callback")
            })
            .unwrap();
        assert_eq!(None, request.state);
    }

    /// Once the client and its redirect URI are verified, an invalid authorization request is
    /// answered by redirecting the error and the state to the client. An unverified client or
    /// redirect URI is never redirected to.
    #[tokio::test]
    async fn authorization_errors_are_redirected_to_verified_clients() {
        let (mut ctx, client, _) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));
        client_store.expect_get().returning(|_, _| Ok(None));
        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        ctx.set_storage(Arc::new(storage));

        let location = |redirect: dropshot::HttpResponseTemporaryRedirect| {
            let response = redirect.to_result().unwrap();
            url::Url::parse(response.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap()
        };

        let unsupported = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(super::AuthorizationQueryForm {
                response_type: Some("token".to_string()),
                ..authorization_query(client_id, &redirect_uri)
            }),
        )
        .await
        .unwrap();
        let unsupported = location(unsupported);
        assert!(unsupported.as_str().starts_with(&redirect_uri));

        // A client with a single registered redirect URI is answered there when it omits one
        let omitted = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(super::AuthorizationQueryForm {
                response_type: Some("token".to_string()),
                redirect_uri: None,
                ..authorization_query(client_id, &redirect_uri)
            }),
        )
        .await
        .unwrap();
        assert!(location(omitted).as_str().starts_with(&redirect_uri));
        assert_eq!(
            vec![
                ("error".to_string(), "unsupported_response_type".to_string()),
                (
                    "error_description".to_string(),
                    "Only response_type=code is supported".to_string()
                ),
                ("state".to_string(), "client state".to_string()),
                ("iss".to_string(), "https://test_public_url".to_string()),
            ],
            unsupported.query_pairs().into_owned().collect::<Vec<_>>()
        );

        let missing_challenge = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(super::AuthorizationQueryForm {
                code_challenge: None,
                ..authorization_query(client_id, &redirect_uri)
            }),
        )
        .await
        .unwrap();
        assert!(
            location(missing_challenge)
                .query_pairs()
                .any(|(key, value)| key == "error" && value == "invalid_request")
        );

        let unknown_client = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(authorization_query(TypedUuid::new_v4(), &redirect_uri)),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(OAuthErrorCode::InvalidClient, unknown_client.error);

        let unregistered_redirect = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(super::AuthorizationQueryForm {
                response_type: Some("token".to_string()),
                ..authorization_query(client_id, "https://elsewhere.example/callback")
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(OAuthErrorCode::InvalidRequest, unregistered_redirect.error);
    }

    /// A token request may only name the resource that its login attempt authorized, and a
    /// request that names no resource is issued for the authorized one.
    #[test]
    fn tokens_are_issued_for_the_authorized_resource() {
        let public_url = "https://api.example.com";

        assert_eq!(
            Audience::Api,
            granted_audience(public_url, None, None).unwrap()
        );
        assert_eq!(
            Audience::Api,
            granted_audience(public_url, Some(public_url), Some(public_url)).unwrap()
        );
        assert_eq!(
            OAuthErrorCode::InvalidTarget,
            granted_audience(
                public_url,
                Some(public_url),
                Some("https://elsewhere.example")
            )
            .unwrap_err()
            .error
        );

        #[cfg(feature = "mcp")]
        {
            let mcp = "https://api.example.com/mcp";
            assert_eq!(
                Audience::Mcp,
                granted_audience(public_url, Some(mcp), None).unwrap()
            );
            assert_eq!(
                Audience::Mcp,
                granted_audience(public_url, Some(mcp), Some(mcp)).unwrap()
            );
            assert_eq!(
                OAuthErrorCode::InvalidTarget,
                granted_audience(public_url, Some(mcp), Some(public_url))
                    .unwrap_err()
                    .error
            );
            assert_eq!(
                OAuthErrorCode::InvalidTarget,
                granted_audience(public_url, Some(public_url), Some(mcp))
                    .unwrap_err()
                    .error
            );
        }
    }

    /// Optional authorization parameters that are sent without a value are read as omitted.
    #[test]
    fn empty_authorization_parameters_are_omitted() {
        let query = serde_urlencoded::from_str::<super::AuthorizationQueryForm>(&format!(
            "client_id={}&redirect_uri=https%3A%2F%2Fclient&response_type=code&state=&scope=&resource=",
            TypedUuid::<OAuthClientId>::new_v4()
        ))
        .unwrap();

        assert_eq!(
            (Some("code"), None, None, None),
            (
                query.response_type.as_deref(),
                query.state,
                query.scope,
                query.resource
            )
        );
    }

    /// A code exchange without a redirect URI is checked against the redirect URI of its login
    /// attempt, and a code exchange that sends one is checked against the one it sent.
    #[test]
    fn exchanges_may_omit_the_redirect_uri() {
        let authorized = "https://client.example.com/callback";

        assert_eq!(
            authorized,
            super::exchange_redirect_uri(None, Some(authorized)).unwrap()
        );
        assert_eq!(
            "https://elsewhere.example.com",
            super::exchange_redirect_uri(
                Some("https://elsewhere.example.com".to_string()),
                Some(authorized)
            )
            .unwrap()
        );
        assert_eq!(
            OAuthErrorCode::InvalidGrant,
            super::exchange_redirect_uri(None, None).unwrap_err().error
        );
    }

    /// A code exchange with a redirect URI that is not registered to the client is refused as an
    /// invalid grant.
    #[test]
    fn unregistered_redirect_uris_are_invalid_grants() {
        assert_eq!(
            OAuthErrorCode::InvalidGrant,
            super::exchange_error(ClientAuthenticationError::UnknownRedirectUri).error
        );
        assert_eq!(
            OAuthErrorCode::InvalidClient,
            super::exchange_error(ClientAuthenticationError::InvalidSecret).error
        );
    }

    /// Identity provider tokens are only issued along with API tokens.
    #[test]
    fn idp_tokens_are_only_issued_to_api_logins() {
        assert_eq!(
            Issuance::Api {
                request_idp_token: true
            },
            Issuance::new(Audience::Api, true).unwrap()
        );

        #[cfg(feature = "mcp")]
        {
            assert_eq!(Issuance::Mcp, Issuance::new(Audience::Mcp, false).unwrap());
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                Issuance::new(Audience::Mcp, true).unwrap_err().error
            );
        }
    }

    /// A login may request the REST API through any provider, the MCP endpoint only through the
    /// MCP provider, and no other resource.
    #[tokio::test]
    async fn logins_request_resources_their_provider_serves() {
        #[allow(unused_mut)]
        let mut ctx = mock_context(Arc::new(MockStorage::new())).await;
        let public_url = ctx.public_url().to_string();

        assert_eq!(
            Audience::Api,
            authorized_audience(&ctx, &OAuthProviderName::Google, None).unwrap()
        );
        assert_eq!(
            Audience::Api,
            authorized_audience(&ctx, &OAuthProviderName::Google, Some(&public_url)).unwrap()
        );
        assert_eq!(
            OAuthErrorCode::InvalidTarget,
            authorized_audience(
                &ctx,
                &OAuthProviderName::Google,
                Some("https://elsewhere.example")
            )
            .unwrap_err()
            .error
        );

        #[cfg(feature = "mcp")]
        {
            let mcp = format!("{public_url}/mcp");
            assert_eq!(
                OAuthErrorCode::InvalidTarget,
                authorized_audience(&ctx, &OAuthProviderName::Google, Some(&mcp))
                    .unwrap_err()
                    .error,
                "The MCP endpoint is refused while no MCP provider is configured"
            );

            ctx.insert_mcp_oauth_provider(
                OAuthProviderName::GitHub,
                Box::new(|| Box::new(NoOpOAuthProvider::new())),
                vec!["read".to_string()],
            );
            assert_eq!(
                Audience::Mcp,
                authorized_audience(&ctx, &OAuthProviderName::GitHub, Some(&mcp)).unwrap()
            );
            assert_eq!(
                OAuthErrorCode::InvalidTarget,
                authorized_audience(&ctx, &OAuthProviderName::Google, Some(&mcp))
                    .unwrap_err()
                    .error
            );
        }
    }

    /// The login attempt records the resource that the login authorized, and a resource that
    /// the provider does not serve is redirected to the client as invalid_target.
    #[tokio::test]
    async fn login_attempts_record_their_resource() {
        let (mut ctx, client, _) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();
        let public_url = ctx.public_url().to_string();

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .returning(move |_, _| Ok(Some(client.clone())));
        let mut attempt_store = MockLoginAttemptStore::new();
        let expected_resource = public_url.clone();
        attempt_store
            .expect_upsert()
            .times(1)
            .withf(move |attempt| attempt.resource.as_deref() == Some(expected_resource.as_str()))
            .returning(|attempt| {
                Ok(LoginAttempt {
                    id: attempt.id,
                    attempt_state: attempt.attempt_state,
                    client_id: attempt.client_id,
                    redirect_uri: attempt.redirect_uri,
                    state: attempt.state,
                    pkce_challenge: attempt.pkce_challenge,
                    pkce_challenge_method: attempt.pkce_challenge_method,
                    resource: attempt.resource,
                    ..mock_completed_attempt()
                })
            });
        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        storage.login_attempt_store = Some(Arc::new(attempt_store));
        ctx.set_storage(Arc::new(storage));

        authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(authorization_query(client_id, &redirect_uri)),
        )
        .await
        .unwrap();

        let refused = authz_code_redirect(
            &ctx,
            &OAuthProviderName::Google,
            super::AuthorizationQuery(super::AuthorizationQueryForm {
                resource: Some("https://elsewhere.example".to_string()),
                ..authorization_query(client_id, &redirect_uri)
            }),
        )
        .await
        .unwrap()
        .to_result()
        .unwrap();
        let location =
            url::Url::parse(refused.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
        assert!(
            location
                .query_pairs()
                .any(|(key, value)| key == "error" && value == "invalid_target")
        );
    }

    /// The resource of a provider code exchange is passed on to the authorization code grant.
    #[test]
    fn code_exchanges_carry_their_resource() {
        let request = AuthorizationCodeRequest::try_from(OAuthAuthzCodeExchangeBody {
            redirect_uri: "https://client/callback".to_string(),
            grant_type: "authorization_code".to_string(),
            code: "code".to_string(),
            code_verifier: "verifier".to_string(),
            resource: Some("https://api.example.com".to_string()),
        })
        .unwrap();
        assert_eq!(Some("https://api.example.com"), request.resource.as_deref());
    }

    /// A login for the REST API keeps its scope, and a login for the MCP endpoint may only ask
    /// for the scopes that MCP tokens may hold.
    #[tokio::test]
    async fn mcp_logins_are_limited_to_mcp_scopes() {
        #[allow(unused_mut)]
        let mut ctx = mock_context(Arc::new(MockStorage::new())).await;

        assert_eq!(
            "user:info:r group:info:w",
            audience_scope(&ctx, Audience::Api, "user:info:r group:info:w".to_string()).unwrap()
        );

        #[cfg(feature = "mcp")]
        {
            ctx.insert_mcp_oauth_provider(
                OAuthProviderName::GitHub,
                Box::new(|| Box::new(NoOpOAuthProvider::new())),
                vec!["user:info:r".to_string()],
            );

            assert_eq!(
                "user:info:r",
                audience_scope(&ctx, Audience::Mcp, "user:info:r".to_string()).unwrap()
            );
            assert_eq!(
                "",
                audience_scope(&ctx, Audience::Mcp, String::new()).unwrap()
            );
            assert_eq!(
                OAuthErrorCode::InvalidScope,
                audience_scope(&ctx, Audience::Mcp, "user:info:r group:info:w".to_string())
                    .unwrap_err()
                    .error
            );
        }
    }
}
