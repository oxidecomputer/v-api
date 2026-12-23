// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{DateTime, Utc};
use db::{
    AccessGroupModel, ApiKeyModel, ApiUserAccessTokenModel, ApiUserContactEmailModel, ApiUserModel,
    ApiUserProviderModel, LinkRequestModel, LoginAttemptModel, MagicLinkAttemptModel,
    MagicLinkModel, MagicLinkRedirectUriModel, MagicLinkSecretModel, MapperEventModel, MapperModel,
    OAuthClientAssertionModel, OAuthClientKeyModel, OAuthClientModel, OAuthClientRedirectUriModel,
    OAuthClientSecretModel, ServiceAccountModel, ServiceAccountTokenModel,
};
use jwk::PublicJwk;
use newtype_uuid::{GenericUuid, TypedUuid, TypedUuidKind, TypedUuidTag};
use partial_struct::partial;
use permissions::Principal;
use schema_ext::{MagicLinkAttemptState, PrincipalKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Display};
use thiserror::Error;
use url::Url;

pub mod db;
pub mod jwk;
pub mod migrations;
pub mod permissions;
#[cfg(feature = "sagas")]
pub mod saga;
pub mod schema;
pub mod schema_ext;
pub mod storage;

pub use {
    permissions::{ArcMap, Permissions},
    schema_ext::{AccessGroupSource, LoginAttemptState, MapperSource},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiUserInfo<T> {
    pub user: ApiUser<T>,
    pub email: Option<ApiUserContactEmail>,
    pub providers: Vec<ApiUserProvider>,
}

impl<T> ApiUserInfo<T> {
    pub fn contact_email(&self) -> Option<&str> {
        self.email.as_ref().map(|email| email.email.as_str())
    }

    pub fn owns_email(&self, email: &str) -> bool {
        self.providers.iter().any(|provider| {
            provider
                .emails
                .iter()
                .map(|s| s.as_str())
                .any(|s| s == email)
        })
    }
}

#[derive(JsonSchema)]
pub enum UserId {}
impl TypedUuidKind for UserId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("user");
        TAG
    }
}

#[partial(NewApiUser)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiUser<T> {
    pub id: TypedUuid<UserId>,
    pub permissions: Permissions<T>,
    pub groups: BTreeSet<TypedUuid<AccessGroupId>>,
    #[partial(NewApiUser(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewApiUser(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewApiUser(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
    #[partial(NewApiUser(skip))]
    #[serde(skip)]
    pub generation: i64,
}

impl<T> From<ApiUserModel<T>> for ApiUser<T> {
    fn from(value: ApiUserModel<T>) -> Self {
        ApiUser {
            id: TypedUuid::from_untyped_uuid(value.id),
            permissions: value.permissions,
            groups: value
                .groups
                .into_iter()
                .filter_map(|g| g.map(TypedUuid::from_untyped_uuid))
                .collect(),
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
            generation: value.generation,
        }
    }
}

#[derive(JsonSchema)]
pub enum UserContactEmailId {}
impl TypedUuidKind for UserContactEmailId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("user-contact-email");
        TAG
    }
}

#[partial(NewApiUserContactEmail)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiUserContactEmail {
    pub id: TypedUuid<UserProviderId>,
    pub user_id: TypedUuid<UserId>,
    pub email: String,
    #[partial(NewApiUserContactEmail(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewApiUserContactEmail(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewApiUserContactEmail(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<ApiUserContactEmailModel> for ApiUserContactEmail {
    fn from(value: ApiUserContactEmailModel) -> Self {
        ApiUserContactEmail {
            id: TypedUuid::from_untyped_uuid(value.id),
            user_id: TypedUuid::from_untyped_uuid(value.api_user_id),
            email: value.email,
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum UserProviderId {}
impl TypedUuidKind for UserProviderId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("user-provider");
        TAG
    }
}

#[partial(NewApiUserProvider)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiUserProvider {
    pub id: TypedUuid<UserProviderId>,
    pub user_id: TypedUuid<UserId>,
    pub provider: String,
    pub provider_id: String,
    pub emails: Vec<String>,
    pub display_names: Vec<String>,
    #[partial(NewApiUserProvider(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewApiUserProvider(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewApiUserProvider(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<ApiUserProviderModel> for ApiUserProvider {
    fn from(value: ApiUserProviderModel) -> Self {
        ApiUserProvider {
            id: TypedUuid::from_untyped_uuid(value.id),
            user_id: TypedUuid::from_untyped_uuid(value.api_user_id),
            provider: value.provider,
            provider_id: value.provider_id,
            emails: value.emails.into_iter().flatten().collect(),
            display_names: value.display_names.into_iter().flatten().collect(),
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum ApiKeyId {}
impl TypedUuidKind for ApiKeyId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("api-key");
        TAG
    }
}

#[partial(NewApiKey)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiKey<T> {
    pub id: TypedUuid<ApiKeyId>,
    pub user_id: TypedUuid<UserId>,
    pub key_signature: String,
    pub permission_boundary: Option<Permissions<T>>,
    pub expires_at: DateTime<Utc>,
    /// The principal that issued the key. Keys created before issuers were recorded have no
    /// issuer.
    pub issuer: Option<Principal>,
    #[partial(NewApiKey(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewApiKey(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewApiKey(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl<T> From<ApiKeyModel<T>> for ApiKey<T> {
    fn from(value: ApiKeyModel<T>) -> Self {
        ApiKey {
            id: TypedUuid::from_untyped_uuid(value.id),
            user_id: TypedUuid::from_untyped_uuid(value.api_user_id),
            key_signature: value.key_signature,
            permission_boundary: value.permission_boundary,
            expires_at: value.expires_at,
            issuer: match (value.issuer_id, value.issuer_kind) {
                (Some(id), Some(PrincipalKind::User)) => {
                    Some(Principal::User(TypedUuid::from_untyped_uuid(id)))
                }
                (Some(id), Some(PrincipalKind::ServiceAccount)) => {
                    Some(Principal::ServiceAccount(TypedUuid::from_untyped_uuid(id)))
                }
                // The database requires both columns to be set together. A partial issuer is
                // treated as unknown.
                (None, None | Some(PrincipalKind::User | PrincipalKind::ServiceAccount))
                | (Some(_), None) => None,
            },
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum AccessTokenId {}
impl TypedUuidKind for AccessTokenId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("access-token");
        TAG
    }
}

#[partial(NewAccessToken)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AccessToken {
    pub id: TypedUuid<AccessTokenId>,
    pub user_id: TypedUuid<UserId>,
    pub revoked_at: Option<DateTime<Utc>>,
    #[partial(NewAccessToken(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewAccessToken(skip))]
    pub updated_at: DateTime<Utc>,
}

impl From<ApiUserAccessTokenModel> for AccessToken {
    fn from(value: ApiUserAccessTokenModel) -> Self {
        AccessToken {
            id: TypedUuid::from_untyped_uuid(value.id),
            user_id: TypedUuid::from_untyped_uuid(value.api_user_id),
            revoked_at: value.revoked_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum LoginAttemptId {}
impl TypedUuidKind for LoginAttemptId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("login-attempt");
        TAG
    }
}

#[partial(NewLoginAttempt)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LoginAttempt {
    pub id: TypedUuid<LoginAttemptId>,
    pub attempt_state: LoginAttemptState,
    pub client_id: TypedUuid<OAuthClientId>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub pkce_challenge: Option<String>,
    pub pkce_challenge_method: Option<String>,
    pub authz_code: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub provider: String,
    pub provider_pkce_verifier: Option<String>,
    pub provider_authz_code: Option<String>,
    pub provider_error: Option<String>,
    #[partial(NewLoginAttempt(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewLoginAttempt(skip))]
    pub updated_at: DateTime<Utc>,
    pub scope: String,
    pub grant_type: String,
    pub device_code: Option<String>,
    pub provider_device_code: Option<String>,
}

impl LoginAttempt {
    pub fn callback_url(&self) -> Result<Option<String>, url::ParseError> {
        let redirect_uri = match &self.redirect_uri {
            Some(uri) => uri,
            None => return Ok(None),
        };
        let mut url = Url::parse(redirect_uri)?;

        {
            let mut pairs = url.query_pairs_mut();
            if let Some(state) = &self.state {
                pairs.append_pair("state", state);
            }
            if let Some(error) = &self.error {
                pairs.append_pair("error", error);
            } else if let Some(authz_code) = &self.authz_code {
                pairs.append_pair("code", authz_code);
            }
        }

        Ok(Some(url.to_string()))
    }
}

#[derive(Debug, Error)]
pub struct InvalidValueError {
    pub field: String,
    pub error: String,
}

impl Display for InvalidValueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} has an invalid value: {}", self.field, self.error)
    }
}

impl NewLoginAttempt {
    pub fn new(
        provider: String,
        client_id: TypedUuid<OAuthClientId>,
        redirect_uri: Option<String>,
        scope: String,
        grant_type: String,
    ) -> Result<Self, InvalidValueError> {
        // Validate that the redirect URI is a well-formed URL. This ensures
        // callback_url() can always parse it later.
        if let Some(uri) = &redirect_uri {
            Url::parse(uri).map_err(|err| InvalidValueError {
                field: "redirect_uri".to_string(),
                error: format!("Invalid URL: {}", err),
            })?;
        }

        Ok(Self {
            id: TypedUuid::new_v4(),
            attempt_state: LoginAttemptState::New,
            client_id,
            redirect_uri,
            state: None,
            pkce_challenge: None,
            pkce_challenge_method: None,
            authz_code: None,
            expires_at: None,
            error: None,
            provider,
            provider_pkce_verifier: None,
            provider_authz_code: None,
            provider_error: None,
            scope,
            grant_type,
            device_code: None,
            provider_device_code: None,
        })
    }
}

impl From<LoginAttemptModel> for LoginAttempt {
    fn from(value: LoginAttemptModel) -> Self {
        Self {
            id: TypedUuid::from_untyped_uuid(value.id),
            attempt_state: value.attempt_state,
            client_id: TypedUuid::from_untyped_uuid(value.client_id),
            redirect_uri: value.redirect_uri,
            state: value.state,
            pkce_challenge: value.pkce_challenge,
            pkce_challenge_method: value.pkce_challenge_method,
            authz_code: value.authz_code,
            expires_at: value.expires_at,
            error: value.error,
            provider: value.provider,
            provider_pkce_verifier: value.provider_pkce_verifier,
            provider_authz_code: value.provider_authz_code,
            provider_error: value.provider_error,
            created_at: value.created_at,
            updated_at: value.updated_at,
            scope: value.scope,
            grant_type: value.grant_type,
            device_code: value.device_code,
            provider_device_code: value.provider_device_code,
        }
    }
}

#[derive(JsonSchema)]
pub enum OAuthClientId {}
impl TypedUuidKind for OAuthClientId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("oauth-client");
        TAG
    }
}

#[partial(NewOAuthClient)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthClient {
    pub id: TypedUuid<OAuthClientId>,
    #[partial(NewOAuthClient(skip))]
    pub secrets: Vec<OAuthClientSecret>,
    #[partial(NewOAuthClient(skip))]
    pub redirect_uris: Vec<OAuthClientRedirectUri>,
    #[partial(NewOAuthClient(skip))]
    pub keys: Vec<OAuthClientKey>,
    #[partial(NewOAuthClient(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewOAuthClient(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl OAuthClient {
    pub fn new(
        client: OAuthClientModel,
        secrets: Vec<OAuthClientSecret>,
        redirect_uris: Vec<OAuthClientRedirectUri>,
        keys: Vec<OAuthClientKey>,
    ) -> Self {
        OAuthClient {
            id: TypedUuid::from_untyped_uuid(client.id),
            secrets,
            redirect_uris,
            keys,
            created_at: client.created_at,
            deleted_at: client.deleted_at,
        }
    }
}

impl From<OAuthClientModel> for OAuthClient {
    fn from(value: OAuthClientModel) -> Self {
        OAuthClient::new(value, vec![], vec![], vec![])
    }
}

/// The permissions an OAuth client holds when it acts as a service account through client
/// credentials. The id is the id of the client.
///
/// A service account holds permissions directly. It belongs to no groups, and permissions that are
/// relative to whoever holds them do not apply to it.
#[partial(NewServiceAccount)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServiceAccount<T> {
    pub id: TypedUuid<OAuthClientId>,
    pub permissions: Permissions<T>,
    #[partial(NewServiceAccount(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewServiceAccount(skip))]
    pub updated_at: DateTime<Utc>,
    /// Incremented by every write to the stored record. A change is only written when this still
    /// matches the value that was read, so concurrent changes can not overwrite each other. It is
    /// internal to storage and is not part of the API.
    #[partial(NewServiceAccount(skip))]
    #[serde(skip)]
    pub generation: i64,
}

impl<T> From<ServiceAccountModel<T>> for ServiceAccount<T> {
    fn from(value: ServiceAccountModel<T>) -> Self {
        ServiceAccount {
            id: TypedUuid::from_untyped_uuid(value.id),
            permissions: value.permissions,
            created_at: value.created_at,
            updated_at: value.updated_at,
            generation: value.generation,
        }
    }
}

#[derive(JsonSchema)]
pub enum ServiceAccountTokenId {}
impl TypedUuidKind for ServiceAccountTokenId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("service-account-token");
        TAG
    }
}

/// An access token issued to an OAuth client acting as a service account
#[partial(NewServiceAccountToken)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServiceAccountToken {
    pub id: TypedUuid<ServiceAccountTokenId>,
    pub oauth_client_id: TypedUuid<OAuthClientId>,
    pub expires_at: DateTime<Utc>,
    #[partial(NewServiceAccountToken(skip))]
    pub revoked_at: Option<DateTime<Utc>>,
    #[partial(NewServiceAccountToken(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewServiceAccountToken(skip))]
    pub updated_at: DateTime<Utc>,
}

impl From<ServiceAccountTokenModel> for ServiceAccountToken {
    fn from(value: ServiceAccountTokenModel) -> Self {
        ServiceAccountToken {
            id: TypedUuid::from_untyped_uuid(value.id),
            oauth_client_id: TypedUuid::from_untyped_uuid(value.oauth_client_id),
            expires_at: value.expires_at,
            revoked_at: value.revoked_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum OAuthSecretId {}
impl TypedUuidKind for OAuthSecretId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("oauth-secret");
        TAG
    }
}

#[partial(NewOAuthClientSecret)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthClientSecret {
    pub id: TypedUuid<OAuthSecretId>,
    pub oauth_client_id: TypedUuid<OAuthClientId>,
    pub secret_signature: String,
    #[partial(NewOAuthClientSecret(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewOAuthClientSecret(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<OAuthClientSecretModel> for OAuthClientSecret {
    fn from(value: OAuthClientSecretModel) -> Self {
        OAuthClientSecret {
            id: TypedUuid::from_untyped_uuid(value.id),
            oauth_client_id: TypedUuid::from_untyped_uuid(value.oauth_client_id),
            secret_signature: value.secret_signature,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum OAuthRedirectUriId {}
impl TypedUuidKind for OAuthRedirectUriId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("oauth-redirect-uri");
        TAG
    }
}

#[partial(NewOAuthClientRedirectUri)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthClientRedirectUri {
    pub id: TypedUuid<OAuthRedirectUriId>,
    pub oauth_client_id: TypedUuid<OAuthClientId>,
    pub redirect_uri: String,
    #[partial(NewOAuthClientRedirectUri(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewOAuthClientRedirectUri(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<OAuthClientRedirectUriModel> for OAuthClientRedirectUri {
    fn from(value: OAuthClientRedirectUriModel) -> Self {
        OAuthClientRedirectUri {
            id: TypedUuid::from_untyped_uuid(value.id),
            oauth_client_id: TypedUuid::from_untyped_uuid(value.oauth_client_id),
            redirect_uri: value.redirect_uri,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum OAuthClientKeyId {}
impl TypedUuidKind for OAuthClientKeyId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("oauth-client-key");
        TAG
    }
}

#[partial(NewOAuthClientKey)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthClientKey {
    pub id: TypedUuid<OAuthClientKeyId>,
    pub oauth_client_id: TypedUuid<OAuthClientId>,
    /// The RFC 7638 §3 thumbprint of the key. Unique across all clients.
    pub thumbprint: String,
    pub jwk: PublicJwk,
    #[partial(NewOAuthClientKey(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewOAuthClientKey(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<OAuthClientKeyModel> for OAuthClientKey {
    fn from(value: OAuthClientKeyModel) -> Self {
        OAuthClientKey {
            id: TypedUuid::from_untyped_uuid(value.id),
            oauth_client_id: TypedUuid::from_untyped_uuid(value.oauth_client_id),
            thumbprint: value.thumbprint,
            jwk: value.jwk,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[partial(NewOAuthClientAssertion)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthClientAssertion {
    pub oauth_client_id: TypedUuid<OAuthClientId>,
    pub jti: String,
    pub expires_at: DateTime<Utc>,
    #[partial(NewOAuthClientAssertion(skip))]
    pub created_at: DateTime<Utc>,
}

impl From<OAuthClientAssertionModel> for OAuthClientAssertion {
    fn from(value: OAuthClientAssertionModel) -> Self {
        OAuthClientAssertion {
            oauth_client_id: TypedUuid::from_untyped_uuid(value.oauth_client_id),
            jti: value.jti,
            expires_at: value.expires_at,
            created_at: value.created_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum MagicLinkId {}
impl TypedUuidKind for MagicLinkId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("magic-link");
        TAG
    }
}

#[partial(NewMagicLink)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MagicLink {
    pub id: TypedUuid<MagicLinkId>,
    #[partial(NewMagicLink(skip))]
    pub secrets: Vec<MagicLinkSecret>,
    #[partial(NewMagicLink(skip))]
    pub redirect_uris: Vec<MagicLinkRedirectUri>,
    #[partial(NewMagicLink(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewMagicLink(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl MagicLink {
    pub fn new(
        client: MagicLinkModel,
        secrets: Vec<MagicLinkSecret>,
        redirect_uris: Vec<MagicLinkRedirectUri>,
    ) -> Self {
        MagicLink {
            id: TypedUuid::from_untyped_uuid(client.id),
            secrets,
            redirect_uris,
            created_at: client.created_at,
            deleted_at: client.deleted_at,
        }
    }
}

impl From<MagicLinkModel> for MagicLink {
    fn from(value: MagicLinkModel) -> Self {
        MagicLink {
            id: TypedUuid::from_untyped_uuid(value.id),
            secrets: vec![],
            redirect_uris: vec![],
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum MagicLinkSecretId {}
impl TypedUuidKind for MagicLinkSecretId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("magic-link-secret");
        TAG
    }
}

#[partial(NewMagicLinkSecret)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MagicLinkSecret {
    pub id: TypedUuid<MagicLinkSecretId>,
    pub magic_link_client_id: TypedUuid<MagicLinkId>,
    pub secret_signature: String,
    #[partial(NewMagicLinkSecret(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewMagicLinkSecret(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<MagicLinkSecretModel> for MagicLinkSecret {
    fn from(value: MagicLinkSecretModel) -> Self {
        MagicLinkSecret {
            id: TypedUuid::from_untyped_uuid(value.id),
            magic_link_client_id: TypedUuid::from_untyped_uuid(value.magic_link_client_id),
            secret_signature: value.secret_signature,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum MagicLinkRedirectUriId {}
impl TypedUuidKind for MagicLinkRedirectUriId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("oauth-redirect-uri");
        TAG
    }
}

#[partial(NewMagicLinkRedirectUri)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MagicLinkRedirectUri {
    pub id: TypedUuid<MagicLinkRedirectUriId>,
    pub magic_link_client_id: TypedUuid<MagicLinkId>,
    pub redirect_uri: String,
    #[partial(NewMagicLinkRedirectUri(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewMagicLinkRedirectUri(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<MagicLinkRedirectUriModel> for MagicLinkRedirectUri {
    fn from(value: MagicLinkRedirectUriModel) -> Self {
        MagicLinkRedirectUri {
            id: TypedUuid::from_untyped_uuid(value.id),
            magic_link_client_id: TypedUuid::from_untyped_uuid(value.magic_link_client_id),
            redirect_uri: value.redirect_uri,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum MagicLinkAttemptId {}
impl TypedUuidKind for MagicLinkAttemptId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("magic-link-attempt");
        TAG
    }
}

#[partial(NewMagicLinkAttempt)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MagicLinkAttempt {
    pub id: TypedUuid<MagicLinkAttemptId>,
    pub attempt_state: MagicLinkAttemptState,
    pub magic_link_client_id: TypedUuid<MagicLinkId>,
    pub recipient: String,
    pub medium: String,
    pub channel: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce_signature: String,
    pub expiration: DateTime<Utc>,
    #[partial(NewMagicLinkAttempt(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewMagicLinkAttempt(skip))]
    pub updated_at: DateTime<Utc>,
}

impl From<MagicLinkAttemptModel> for MagicLinkAttempt {
    fn from(value: MagicLinkAttemptModel) -> Self {
        MagicLinkAttempt {
            id: TypedUuid::from_untyped_uuid(value.id),
            attempt_state: value.attempt_state,
            magic_link_client_id: TypedUuid::from_untyped_uuid(value.magic_link_client_id),
            recipient: value.recipient,
            medium: value.medium,
            channel: value.channel,
            redirect_uri: value.redirect_uri,
            scope: value.scope,
            nonce_signature: value.nonce_signature,
            expiration: value.expiration,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum AccessGroupId {}
impl TypedUuidKind for AccessGroupId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("access-group");
        TAG
    }
}

#[partial(NewAccessGroup)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AccessGroup<T> {
    pub id: TypedUuid<AccessGroupId>,
    pub name: String,
    pub permissions: Permissions<T>,
    #[partial(NewAccessGroup(skip))]
    pub source: AccessGroupSource,
    #[partial(NewAccessGroup(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewAccessGroup(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewAccessGroup(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
    #[partial(NewAccessGroup(skip))]
    #[serde(skip)]
    pub generation: i64,
}

impl<T> From<AccessGroupModel<T>> for AccessGroup<T> {
    fn from(value: AccessGroupModel<T>) -> Self {
        AccessGroup {
            id: TypedUuid::from_untyped_uuid(value.id),
            name: value.name,
            permissions: value.permissions,
            // By definition a stored group is dynamic
            source: AccessGroupSource::Dynamic,
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
            generation: value.generation,
        }
    }
}

#[derive(JsonSchema)]
pub enum MapperId {}
impl TypedUuidKind for MapperId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("mapper");
        TAG
    }
}

#[partial(NewMapper)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Mapper {
    pub id: TypedUuid<MapperId>,
    pub name: String,
    pub rule: Value,
    pub activations: Option<i32>,
    pub max_activations: Option<i32>,
    #[partial(NewMapper(skip))]
    pub source: MapperSource,
    #[partial(NewMapper(skip))]
    pub depleted_at: Option<DateTime<Utc>>,
    #[partial(NewMapper(skip))]
    pub created_at: DateTime<Utc>,
    #[partial(NewMapper(skip))]
    pub updated_at: DateTime<Utc>,
    #[partial(NewMapper(skip))]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl From<MapperModel> for Mapper {
    fn from(value: MapperModel) -> Self {
        Mapper {
            id: TypedUuid::from_untyped_uuid(value.id),
            name: value.name,
            rule: value.rule,
            activations: value.activations,
            max_activations: value.max_activations,
            // By definition a stored mapper is dynamic
            source: MapperSource::Dynamic,
            depleted_at: value.depleted_at,
            created_at: value.created_at,
            updated_at: value.updated_at,
            deleted_at: value.deleted_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum MapperEventId {}
impl TypedUuidKind for MapperEventId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("mapper-event");
        TAG
    }
}

#[partial(NewMapperEvent)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MapperEvent {
    pub id: TypedUuid<MapperEventId>,
    pub mapper_id: TypedUuid<MapperId>,
    pub mapper_name: String,
    pub user_id: TypedUuid<UserId>,
    pub rule: Value,
    pub source: MapperSource,
    #[partial(NewMapperEvent(skip))]
    pub created_at: DateTime<Utc>,
}

impl From<MapperEventModel> for MapperEvent {
    fn from(value: MapperEventModel) -> Self {
        MapperEvent {
            id: TypedUuid::from_untyped_uuid(value.id),
            mapper_id: TypedUuid::from_untyped_uuid(value.mapper_id),
            mapper_name: value.mapper_name,
            user_id: TypedUuid::from_untyped_uuid(value.user_id),
            rule: value.rule,
            source: value.source,
            created_at: value.created_at,
        }
    }
}

#[derive(JsonSchema)]
pub enum LinkRequestId {}
impl TypedUuidKind for LinkRequestId {
    fn tag() -> TypedUuidTag {
        const TAG: TypedUuidTag = TypedUuidTag::new("link-request");
        TAG
    }
}

#[partial(NewLinkRequest)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LinkRequest {
    pub id: TypedUuid<LinkRequestId>,
    pub source_provider_id: TypedUuid<UserProviderId>,
    pub source_user_id: TypedUuid<UserId>,
    pub target_user_id: TypedUuid<UserId>,
    pub secret_signature: String,
    #[partial(NewLinkRequest(skip))]
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

impl From<LinkRequestModel> for LinkRequest {
    fn from(value: LinkRequestModel) -> Self {
        LinkRequest {
            id: TypedUuid::from_untyped_uuid(value.id),
            source_provider_id: TypedUuid::from_untyped_uuid(value.source_provider_id),
            source_user_id: TypedUuid::from_untyped_uuid(value.source_api_user_id),
            target_user_id: TypedUuid::from_untyped_uuid(value.target_api_user_id),
            secret_signature: value.secret_signature,
            created_at: value.created_at,
            expires_at: value.expires_at,
            completed_at: value.completed_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Utc;
    use newtype_uuid::TypedUuid;

    use crate::{ApiUser, ApiUserContactEmail, ApiUserInfo, ApiUserProvider};

    #[test]
    fn test_user_owns_email() {
        let api_user_id = TypedUuid::new_v4();
        let user = ApiUserInfo {
            user: ApiUser::<()> {
                id: api_user_id,
                permissions: Vec::new().into(),
                groups: BTreeSet::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            },
            email: Some(ApiUserContactEmail {
                id: TypedUuid::new_v4(),
                user_id: api_user_id,
                email: "not-user@company".to_string(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
            }),
            providers: vec![ApiUserProvider {
                id: TypedUuid::new_v4(),
                user_id: api_user_id,
                provider: "local".to_string(),
                provider_id: "123".to_string(),
                emails: vec!["user@company".to_string()],
                display_names: vec![],
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
            }],
        };

        // Users own email addresses defined by their providers
        assert!(user.owns_email("user@company"));
        assert!(!user.owns_email("user@company-two"));

        // But they do not own emails defined by their email contact
        assert!(!user.owns_email("not-user@company"));
    }
}
