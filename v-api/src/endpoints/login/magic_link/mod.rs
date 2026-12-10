// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{Duration, Utc};
use dropshot::{
    ClientErrorStatusCode, ErrorStatusCode, HttpError, HttpResponseHeaders, HttpResponseOk, Path,
    RequestContext, TypedBody,
};
use newtype_uuid::{GenericUuid, TypedUuid};
use schemars::JsonSchema;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::ops::Add;
use tracing::instrument;
use url::Url;
use uuid::Uuid;
use v_model::{
    MagicLink, MagicLinkAttemptId, MagicLinkId,
    permissions::PermissionStorage,
    schema_ext::{MagicLinkAttemptState, MagicLinkMedium},
    storage::StoreError,
};

use crate::{
    ApiContext, VContext,
    authn::{
        Verify,
        key::{KEY_SECRET_LEN, NONCE_SECRET_LEN, RawKey},
    },
    context::magic_link::{MagicLinkSendError, MagicLinkTransitionError},
    email::email_domain,
    endpoints::login::{ExternalUserId, UserInfo, oauth::flow::token_response},
    permissions::VAppPermission,
    response::{ResourceError, bad_request, internal_error, to_internal_error},
    secrets::OpenApiSecretString,
};

pub mod client;

static EXPIRATION_MAX: Duration = Duration::minutes(15);

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MagicLinkPath {
    channel: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MagicLinkSendRequest {
    client_id: TypedUuid<MagicLinkId>,
    medium: MagicLinkMedium,
    secret: OpenApiSecretString,
    recipient: String,
    redirect_uri: Url,
    expires_in: i64,
    scope: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MagicLinkSendResponse {
    attempt_id: TypedUuid<MagicLinkAttemptId>,
}

#[instrument(skip(rqctx, body), err(Debug))]
pub async fn magic_link_send_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    path: Path<MagicLinkPath>,
    body: TypedBody<MagicLinkSendRequest>,
) -> Result<HttpResponseOk<MagicLinkSendResponse>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let path = path.into_inner();
    let body = body.into_inner();

    Ok(HttpResponseOk(
        magic_link_send_op_inner(
            ctx,
            body.client_id,
            body.medium,
            &path.channel,
            body.secret,
            body.recipient,
            body.redirect_uri,
            body.expires_in,
            body.scope.unwrap_or_default(),
        )
        .await?,
    ))
}

#[allow(clippy::too_many_arguments)]
#[instrument(skip(ctx, secret, recipient, redirect_uri))]
async fn magic_link_send_op_inner<T>(
    ctx: &VContext<T>,
    client_id: TypedUuid<MagicLinkId>,
    medium: MagicLinkMedium,
    channel: &str,
    secret: OpenApiSecretString,
    recipient: String,
    redirect_uri: Url,
    expires_in: i64,
    scope: String,
) -> Result<MagicLinkSendResponse, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    tracing::info!("Handling magic link send request");

    // Validate scope. An empty scope means no permissions.
    // Use the special scope "full" to request all permissions.
    if let Err(err) = T::from_scope_arg(&scope) {
        tracing::warn!(?err, ?scope, "Client submitted an invalid scope");
        return Err(bad_request(format!("Invalid scope: {}", scope)));
    }

    // The recipient becomes a verified email that mappers match on, so it must be unambiguous
    if email_domain(&recipient).is_none() {
        tracing::info!("Client submitted an invalid recipient");
        return Err(bad_request("Invalid recipient"));
    }

    // Any caller may create a magic link attempt by supplying the clients secret
    let key = RawKey::decode::<KEY_SECRET_LEN>(secret.0.expose_secret()).map_err(|err| {
        tracing::info!(?err, "Request supplied malformed secret");
        bad_request("Malformed secret".to_string())
    })?;
    let client = ctx
        .magic_link
        .get_magic_link(&ctx.builtin_registration_user(), &client_id)
        .await?;

    let client = (client.is_secret_valid(&key, ctx)
        && client.is_redirect_uri_valid(redirect_uri.as_str()))
    .then_some(client)
    .ok_or(ResourceError::<StoreError>::DoesNotExist)?;

    tracing::debug!(id = ?client.id, "Acquired magic link client");

    let key = RawKey::generate::<NONCE_SECRET_LEN>(&Uuid::new_v4());
    let attempt = ctx
        .magic_link
        .send_login_attempt(
            key,
            ctx.signer(),
            client.id,
            &redirect_uri,
            medium,
            channel,
            &scope,
            Utc::now().add(Duration::seconds(expires_in).min(EXPIRATION_MAX)),
            &recipient,
        )
        .await;

    match attempt {
        Ok(attempt) => Ok(MagicLinkSendResponse {
            attempt_id: attempt.id,
        }),
        Err(ResourceError::InternalError(err)) => Err(err.into()),
        Err(err) => Err(err.into()),
    }
}

impl From<MagicLinkSendError> for HttpError {
    fn from(value: MagicLinkSendError) -> Self {
        match value {
            MagicLinkSendError::ApiKey(err) => ResourceError::InternalError(err).into(),
            MagicLinkSendError::FailedToBuildMessage => internal_error("Failed to build message"),
            MagicLinkSendError::NoMessageBuilder(target) => internal_error(format!(
                "No message builder is available for ({}, {})",
                target.medium, target.channel
            )),
            MagicLinkSendError::NoMessageSender(target) => internal_error(format!(
                "No message sender is available for ({}, {})",
                target.medium, target.channel
            )),
            MagicLinkSendError::Send(err) => internal_error(err.to_string()),
            MagicLinkSendError::Signing(err) => ResourceError::InternalError(err).into(),
            MagicLinkSendError::Storage(err) => ResourceError::InternalError(err).into(),
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MagicLinkExchangeRequest {
    attempt_id: TypedUuid<MagicLinkAttemptId>,
    recipient: String,
    secret: OpenApiSecretString,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct MagicLinkExchangeResponse {
    token_type: String,
    access_token: String,
    expires_in: i64,
}

#[instrument(skip(rqctx, body), err(Debug))]
pub async fn magic_link_exchange_op<T>(
    rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    body: TypedBody<MagicLinkExchangeRequest>,
) -> Result<HttpResponseHeaders<HttpResponseOk<MagicLinkExchangeResponse>>, HttpError>
where
    T: VAppPermission + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let body = body.into_inner();

    // Also checked at send, but attempts created before that check existed may be outstanding
    if email_domain(&body.recipient).is_none() {
        tracing::info!("Client submitted an invalid recipient");
        return Err(bad_request("Invalid recipient"));
    }

    // Any caller may consume a magic link by supplying the attempt secret
    let key = RawKey::decode::<NONCE_SECRET_LEN>(body.secret.0.expose_secret())
        .map_err(to_internal_error)?;

    let attempt = ctx
        .magic_link
        .complete_login_attempt(body.attempt_id, &key, ctx)
        .await
        .map_err(|err| match err {
            ResourceError::InternalError(MagicLinkTransitionError::State(
                MagicLinkAttemptState::Complete,
            )) => bad_request("Login link has already been used"),
            ResourceError::InternalError(MagicLinkTransitionError::Expired) => {
                bad_request("Login link is expired")
            }
            err => err.into(),
        })?;

    // Verify that the submitted recipient email address matches the one that this attempt was
    // generated for
    let recipient_signature = hex::decode(&attempt.recipient).unwrap_or_default();
    if ctx
        .verify(body.recipient.as_bytes(), &recipient_signature)
        .verified
    {
        // Register this user as an API user if needed
        let (api_user_info, api_user_provider) = ctx
            .register_api_user(
                &ctx.builtin_registration_user(),
                UserInfo {
                    external_id: ExternalUserId::MagicLink(body.recipient.clone()),
                    verified_emails: vec![body.recipient],
                    display_name: None,
                    idp_token: None,
                },
            )
            .await?;

        tracing::info!(api_user_id = ?api_user_info.user.id, "Retrieved api user to generate access token for");

        let scope = attempt
            .scope
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect::<Vec<_>>();

        let token = ctx
            .generate_access_token(
                &ctx.builtin_registration_user(),
                &api_user_info.user.id,
                &api_user_provider.id,
                attempt.magic_link_client_id.into_untyped_uuid(),
                scope,
            )
            .await?;

        Ok(token_response(HttpResponseOk(MagicLinkExchangeResponse {
            token_type: "Bearer".to_string(),
            access_token: token.signed_token,
            expires_in: token.expires_in,
        })))
    } else {
        Err(bad_request("Invalid reciption"))
    }
}

impl From<MagicLinkTransitionError> for HttpError {
    fn from(value: MagicLinkTransitionError) -> Self {
        match value {
            MagicLinkTransitionError::Expired => HttpError {
                headers: None,
                status_code: ClientErrorStatusCode::CONFLICT.into(),
                error_code: Some("expired".to_string()),
                external_message: "Magic link attempt is expired".to_string(),
                internal_message: "Magic link attempt is expired".to_string(),
            },
            MagicLinkTransitionError::Nonce => HttpError {
                headers: None,
                status_code: ClientErrorStatusCode::CONFLICT.into(),
                error_code: Some("invalid_nonce".to_string()),
                external_message: "Supplied nonce is invalid".to_string(),
                internal_message: "Supplied nonce is invalid".to_string(),
            },
            MagicLinkTransitionError::State(state) => HttpError {
                headers: None,
                status_code: ClientErrorStatusCode::CONFLICT.into(),
                error_code: Some("invalid_state".to_string()),
                external_message: "Magic link has already been sent or completed".to_string(),
                internal_message: format!(
                    "Magic link attempted to send while in the {} state",
                    state
                ),
            },
            MagicLinkTransitionError::Storage(err) => ResourceError::InternalError(err).into(),
            MagicLinkTransitionError::Unknown => HttpError {
                headers: None,
                status_code: ErrorStatusCode::INTERNAL_SERVER_ERROR,
                error_code: None,
                external_message: "".to_string(),
                internal_message: "Unknown error occurred".to_string(),
            },
        }
    }
}

pub trait CheckMagicLinkClient {
    fn is_secret_valid<T>(&self, key: &RawKey, verifier: &T) -> bool
    where
        T: Verify;
    fn is_redirect_uri_valid(&self, redirect_uri: &str) -> bool;
}

impl CheckMagicLinkClient for MagicLink {
    fn is_secret_valid<T>(&self, key: &RawKey, verifier: &T) -> bool
    where
        T: Verify,
    {
        for secret in self
            .secrets
            .iter()
            .filter(|secret| secret.deleted_at.is_none())
        {
            match key.verify(verifier, secret.secret_signature.as_bytes()) {
                Ok(_) => return true,
                Err(err) => {
                    tracing::debug!(?err, ?secret.id, "Client contains an invalid secret signature");
                }
            }
        }

        false
    }

    fn is_redirect_uri_valid(&self, redirect_uri: &str) -> bool {
        tracing::trace!(?redirect_uri, valid_uris = ?self.redirect_uris, "Checking redirect uri against list of valid uris");
        super::is_redirect_uri_valid(
            redirect_uri,
            self.redirect_uris
                .iter()
                .filter(|r| r.deleted_at.is_none())
                .map(|r| r.redirect_uri.as_str()),
        )
    }
}
