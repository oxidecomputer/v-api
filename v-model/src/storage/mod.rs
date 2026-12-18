// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fmt::Debug;

pub use async_bb8_diesel::{ConnectionError, PoolError};
use async_trait::async_trait;
use bb8::RunError;
use chrono::{DateTime, Utc};
pub use diesel::result::Error as DbError;
use diesel::result::{DatabaseErrorKind, Error as DieselError};
#[cfg(feature = "mock")]
use mockall::automock;
use newtype_uuid::TypedUuid;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AccessGroup, AccessGroupId, AccessToken, AccessTokenId, ApiKey, ApiKeyId, ApiUserContactEmail,
    ApiUserInfo, ApiUserProvider, LinkRequest, LinkRequestId, LoginAttempt, LoginAttemptId,
    MagicLink, MagicLinkAttempt, MagicLinkAttemptId, MagicLinkId, MagicLinkRedirectUri,
    MagicLinkRedirectUriId, MagicLinkSecret, MagicLinkSecretId, Mapper, MapperEvent, MapperEventId,
    MapperId, MapperSource, NewAccessGroup, NewAccessToken, NewApiKey, NewApiUser,
    NewApiUserContactEmail, NewApiUserProvider, NewLinkRequest, NewLoginAttempt, NewMagicLink,
    NewMagicLinkAttempt, NewMagicLinkRedirectUri, NewMagicLinkSecret, NewMapper, NewMapperEvent,
    NewOAuthClient, NewOAuthClientAssertion, NewOAuthClientKey, NewOAuthClientRedirectUri,
    NewOAuthClientSecret, NewServiceAccount, NewServiceAccountToken, OAuthClient,
    OAuthClientAssertion, OAuthClientId, OAuthClientKey, OAuthClientKeyId, OAuthClientRedirectUri,
    OAuthClientSecret, OAuthRedirectUriId, OAuthSecretId, ServiceAccount, ServiceAccountToken,
    ServiceAccountTokenId, UserContactEmailId, UserId, UserProviderId,
    schema_ext::{LoginAttemptState, MagicLinkAttemptState, MapperEventKind, MapperKind},
};

pub mod postgres;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Connection failure: {0}")]
    Conn(#[from] RunError<ConnectionError>),
    #[error("Database failure due to uniqueness constraint")]
    Conflict,
    #[error("Database failure: {0}")]
    Db(DbError),
    #[error("Database invariant failed to hold")]
    InvariantFailed(String),
    #[error("Connection pool failure: {0}")]
    Pool(#[from] PoolError),
    #[error("Unknown error")]
    Unknown,
}

impl From<DbError> for StoreError {
    fn from(value: DbError) -> Self {
        match value {
            DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _) => Self::Conflict,
            _ => Self::Db(value),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct ListPagination {
    pub offset: i64,
    pub limit: i64,
}

impl Default for ListPagination {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 10,
        }
    }
}

/// The direction that a list of records is sorted in
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortDirection {
    /// Oldest records first
    #[default]
    Ascending,
    /// Newest records first
    Descending,
}

impl ListPagination {
    pub fn latest() -> Self {
        Self::default().limit(1)
    }

    pub fn unlimited() -> ListPagination {
        ListPagination::default().limit(9999999999)
    }

    pub fn offset(mut self, offset: i64) -> Self {
        self.offset = offset;
        self
    }

    pub fn limit(mut self, limit: i64) -> Self {
        self.limit = limit;
        self
    }
}

#[derive(Debug, Default)]
pub struct ApiUserFilter {
    pub id: Option<Vec<TypedUuid<UserId>>>,
    pub email: Option<Vec<String>>,
    pub groups: Option<Vec<TypedUuid<AccessGroupId>>>,
    pub deleted: bool,
}

impl ApiUserFilter {
    pub fn id(mut self, id: Vec<TypedUuid<UserId>>) -> Self {
        self.id = Some(id);
        self
    }

    pub fn email(mut self, email: Vec<String>) -> Self {
        self.email = Some(email);
        self
    }

    pub fn groups(mut self, groups: Vec<TypedUuid<AccessGroupId>>) -> Self {
        self.groups = Some(groups);
        self
    }

    pub fn deleted(mut self, deleted: bool) -> Self {
        self.deleted = deleted;
        self
    }
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ApiUserStore<T: Send + Sync> {
    async fn get(
        &self,
        id: &TypedUuid<UserId>,
        deleted: bool,
    ) -> Result<Option<ApiUserInfo<T>>, StoreError>;
    async fn list(
        &self,
        filter: ApiUserFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserInfo<T>>, StoreError>;
    async fn create(&self, api_user: NewApiUser<T>) -> Result<ApiUserInfo<T>, StoreError>;
    async fn update(
        &self,
        api_user: NewApiUser<T>,
        expected_generation: i64,
    ) -> Result<Option<ApiUserInfo<T>>, StoreError>;
    async fn delete(&self, id: &TypedUuid<UserId>) -> Result<Option<ApiUserInfo<T>>, StoreError>;
}

#[derive(Debug, Default)]
pub struct ApiKeyFilter {
    pub id: Option<Vec<TypedUuid<ApiKeyId>>>,
    pub api_user_id: Option<Vec<TypedUuid<UserId>>>,
    pub key_signature: Option<Vec<String>>,
    pub expired: bool,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ApiKeyStore<T: Send + Sync> {
    async fn get(
        &self,
        id: &TypedUuid<ApiKeyId>,
        deleted: bool,
    ) -> Result<Option<ApiKey<T>>, StoreError>;
    async fn list(
        &self,
        filter: ApiKeyFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiKey<T>>, StoreError>;
    async fn upsert(&self, token: NewApiKey<T>) -> Result<ApiKey<T>, StoreError>;
    async fn delete(&self, id: &TypedUuid<ApiKeyId>) -> Result<Option<ApiKey<T>>, StoreError>;
}

#[derive(Debug, Default)]
pub struct ApiUserContactEmailFilter {
    pub id: Option<Vec<TypedUuid<UserContactEmailId>>>,
    pub api_user_id: Option<Vec<TypedUuid<UserId>>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ApiUserContactEmailStore {
    async fn get(
        &self,
        id: &TypedUuid<UserContactEmailId>,
        deleted: bool,
    ) -> Result<Option<ApiUserContactEmail>, StoreError>;
    async fn list(
        &self,
        filter: ApiUserContactEmailFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserContactEmail>, StoreError>;
    async fn upsert(
        &self,
        new_contact_email: NewApiUserContactEmail,
    ) -> Result<ApiUserContactEmail, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<UserContactEmailId>,
    ) -> Result<Option<ApiUserContactEmail>, StoreError>;
}

#[derive(Debug, Default)]
pub struct ApiUserProviderFilter {
    pub id: Option<Vec<TypedUuid<UserProviderId>>>,
    pub api_user_id: Option<Vec<TypedUuid<UserId>>>,
    pub provider: Option<Vec<String>>,
    pub provider_id: Option<Vec<String>>,
    /// Match `provider_id` ignoring case, for providers whose ids are emails
    pub provider_id_ignore_case: bool,
    pub email: Option<Vec<String>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ApiUserProviderStore {
    async fn get(
        &self,
        id: &TypedUuid<UserProviderId>,
        deleted: bool,
    ) -> Result<Option<ApiUserProvider>, StoreError>;
    async fn list(
        &self,
        filter: ApiUserProviderFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserProvider>, StoreError>;
    async fn upsert(&self, api_user: NewApiUserProvider) -> Result<ApiUserProvider, StoreError>;
    async fn transfer(
        &self,
        api_user: NewApiUserProvider,
        current_api_user_id: TypedUuid<UserId>,
    ) -> Result<ApiUserProvider, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<UserProviderId>,
    ) -> Result<Option<ApiUserProvider>, StoreError>;
}

#[derive(Debug, Default)]
pub struct AccessTokenFilter {
    pub id: Option<Vec<TypedUuid<AccessTokenId>>>,
    pub api_user_id: Option<Vec<TypedUuid<UserId>>>,
    pub revoked: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait AccessTokenStore {
    async fn get(
        &self,
        id: &TypedUuid<AccessTokenId>,
        revoked: bool,
    ) -> Result<Option<AccessToken>, StoreError>;
    async fn list(
        &self,
        filter: AccessTokenFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<AccessToken>, StoreError>;
    async fn upsert(&self, token: NewAccessToken) -> Result<AccessToken, StoreError>;
}

#[derive(Debug, Default)]
pub struct LoginAttemptFilter {
    pub id: Option<Vec<TypedUuid<LoginAttemptId>>>,
    pub client_id: Option<Vec<TypedUuid<OAuthClientId>>>,
    pub attempt_state: Option<Vec<LoginAttemptState>>,
    pub authz_code: Option<Vec<String>>,
    pub provider: Option<Vec<String>>,
    pub device_code: Option<Vec<String>>,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait LoginAttemptStore {
    async fn get(&self, id: &TypedUuid<LoginAttemptId>)
    -> Result<Option<LoginAttempt>, StoreError>;
    async fn list(
        &self,
        filter: LoginAttemptFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<LoginAttempt>, StoreError>;
    async fn upsert(&self, attempt: NewLoginAttempt) -> Result<LoginAttempt, StoreError>;
    /// Atomically update a login attempt, but only if it is currently in the `expected_state`.
    /// The `attempt` must have the desired target state and any other field updates already set.
    /// Returns `StoreError::InvariantFailed` if the attempt is not in the expected state,
    /// which prevents TOCTOU races on state transitions.
    async fn update_if_state(
        &self,
        attempt: NewLoginAttempt,
        expected_state: LoginAttemptState,
    ) -> Result<LoginAttempt, StoreError>;
}

#[derive(Debug, Default)]
pub struct OAuthClientFilter {
    pub id: Option<Vec<TypedUuid<OAuthClientId>>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait OAuthClientStore {
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientId>,
        deleted: bool,
    ) -> Result<Option<OAuthClient>, StoreError>;
    async fn list(
        &self,
        filter: OAuthClientFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<OAuthClient>, StoreError>;
    async fn upsert(&self, client: NewOAuthClient) -> Result<OAuthClient, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<OAuthClientId>,
    ) -> Result<Option<OAuthClient>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait OAuthClientSecretStore {
    async fn upsert(&self, secret: NewOAuthClientSecret) -> Result<OAuthClientSecret, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<OAuthSecretId>,
    ) -> Result<Option<OAuthClientSecret>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait OAuthClientRedirectUriStore {
    async fn upsert(
        &self,
        redirect_uri: NewOAuthClientRedirectUri,
    ) -> Result<OAuthClientRedirectUri, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<OAuthRedirectUriId>,
    ) -> Result<Option<OAuthClientRedirectUri>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ServiceAccountStore<T: Send + Sync> {
    /// The service account of an OAuth client, or `None` when the client has never been granted
    /// a permission
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientId>,
    ) -> Result<Option<ServiceAccount<T>>, StoreError>;
    /// Store the first permissions of a service account. Fails with [`StoreError::Conflict`] when
    /// the service account already exists, which means a concurrent change wrote it first.
    async fn create(&self, account: NewServiceAccount<T>) -> Result<ServiceAccount<T>, StoreError>;
    /// Write the service account's permissions only if its generation is still
    /// `expected_generation`. Returns `None` without writing when another write has landed since
    /// the read.
    async fn update(
        &self,
        account: NewServiceAccount<T>,
        expected_generation: i64,
    ) -> Result<Option<ServiceAccount<T>>, StoreError>;
}

#[derive(Debug, Default, PartialEq)]
pub struct ServiceAccountTokenFilter {
    pub oauth_client_id: Option<Vec<TypedUuid<OAuthClientId>>>,
    /// Include tokens that have been revoked
    pub revoked: bool,
    /// Include tokens whose expiration has passed
    pub expired: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait ServiceAccountTokenStore {
    /// A token by its id. Revoked tokens are only returned when `revoked` is true.
    async fn get(
        &self,
        id: &TypedUuid<ServiceAccountTokenId>,
        revoked: bool,
    ) -> Result<Option<ServiceAccountToken>, StoreError>;
    /// Tokens matching the filter, newest first
    async fn list(
        &self,
        filter: ServiceAccountTokenFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ServiceAccountToken>, StoreError>;
    /// Record a newly issued token. Fails with [`StoreError::Conflict`] when a token with the same
    /// id already exists.
    async fn create(
        &self,
        token: NewServiceAccountToken,
    ) -> Result<ServiceAccountToken, StoreError>;
    /// Revoke a token. Returns `None` when there is no unrevoked token with the id.
    async fn revoke(
        &self,
        id: &TypedUuid<ServiceAccountTokenId>,
    ) -> Result<Option<ServiceAccountToken>, StoreError>;
}

#[derive(Debug, Default)]
pub struct OAuthClientKeyFilter {
    pub id: Option<Vec<TypedUuid<OAuthClientKeyId>>>,
    pub oauth_client_id: Option<Vec<TypedUuid<OAuthClientId>>>,
    pub thumbprint: Option<Vec<String>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait OAuthClientKeyStore {
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientKeyId>,
        deleted: bool,
    ) -> Result<Option<OAuthClientKey>, StoreError>;
    async fn list(
        &self,
        filter: OAuthClientKeyFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<OAuthClientKey>, StoreError>;
    /// Store a new key. A key whose thumbprint is already registered to any client, even as a
    /// deleted key must fail with [`StoreError::Conflict`].
    async fn insert(&self, key: NewOAuthClientKey) -> Result<OAuthClientKey, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<OAuthClientKeyId>,
    ) -> Result<Option<OAuthClientKey>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait OAuthClientAssertionStore {
    /// Record an accepted assertion. This must fail with [`StoreError::Conflict`] when an
    /// assertion with the same jti, for a given client, already exists.
    async fn record(
        &self,
        assertion: NewOAuthClientAssertion,
    ) -> Result<OAuthClientAssertion, StoreError>;
    /// Returning how many assertions were removed.
    async fn delete_expired(&self, before: DateTime<Utc>) -> Result<usize, StoreError>;
}

#[derive(Debug, Default)]
pub struct MagicLinkFilter {
    pub id: Option<Vec<TypedUuid<MagicLinkId>>>,
    pub signature: Option<Vec<String>>,
    pub redirect_uri: Option<Vec<String>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MagicLinkStore {
    async fn get(
        &self,
        id: &TypedUuid<MagicLinkId>,
        deleted: bool,
    ) -> Result<Option<MagicLink>, StoreError>;
    async fn list(
        &self,
        filter: MagicLinkFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MagicLink>, StoreError>;
    async fn upsert(&self, client: NewMagicLink) -> Result<MagicLink, StoreError>;
    async fn delete(&self, id: &TypedUuid<MagicLinkId>) -> Result<Option<MagicLink>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MagicLinkSecretStore {
    async fn upsert(&self, secret: NewMagicLinkSecret) -> Result<MagicLinkSecret, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<MagicLinkSecretId>,
    ) -> Result<Option<MagicLinkSecret>, StoreError>;
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MagicLinkRedirectUriStore {
    async fn upsert(
        &self,
        redirect_uri: NewMagicLinkRedirectUri,
    ) -> Result<MagicLinkRedirectUri, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<MagicLinkRedirectUriId>,
    ) -> Result<Option<MagicLinkRedirectUri>, StoreError>;
}

#[derive(Debug, Default)]
pub struct MagicLinkAttemptFilter {
    pub id: Option<Vec<TypedUuid<MagicLinkAttemptId>>>,
    pub client_id: Option<Vec<TypedUuid<OAuthClientId>>>,
    pub attempt_state: Option<Vec<MagicLinkAttemptState>>,
    pub medium: Option<Vec<String>>,
    pub channel: Option<Vec<String>>,
    pub signature: Option<Vec<String>>,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MagicLinkAttemptStore {
    async fn get(
        &self,
        id: &TypedUuid<MagicLinkAttemptId>,
    ) -> Result<Option<MagicLinkAttempt>, StoreError>;
    async fn list(
        &self,
        filter: MagicLinkAttemptFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MagicLinkAttempt>, StoreError>;
    async fn upsert(&self, attempt: NewMagicLinkAttempt) -> Result<MagicLinkAttempt, StoreError>;
    async fn transition(
        &self,
        id: &TypedUuid<MagicLinkAttemptId>,
        signature: &str,
        from: MagicLinkAttemptState,
        to: MagicLinkAttemptState,
    ) -> Result<Option<MagicLinkAttempt>, StoreError>;
}

#[derive(Debug, Default, PartialEq)]
pub struct AccessGroupFilter {
    pub id: Option<Vec<TypedUuid<AccessGroupId>>>,
    pub name: Option<Vec<String>>,
    pub deleted: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait AccessGroupStore<T: Send + Sync> {
    async fn get(
        &self,
        id: &TypedUuid<AccessGroupId>,
        deleted: bool,
    ) -> Result<Option<AccessGroup<T>>, StoreError>;
    async fn list(
        &self,
        filter: AccessGroupFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<AccessGroup<T>>, StoreError>;
    /// Store a group. When a group with the same id already exists only its permissions are
    /// replaced, and its name is kept.
    async fn upsert(&self, group: &NewAccessGroup<T>) -> Result<AccessGroup<T>, StoreError>;
    /// Write the group's permissions only if its generation is still `expected_generation`.
    ///
    /// A group's name is never changed after it is created. Mappers resolve groups by name, so
    /// renaming a group would silently change which users mappers place into it.
    async fn update(
        &self,
        group: &NewAccessGroup<T>,
        expected_generation: i64,
    ) -> Result<Option<AccessGroup<T>>, StoreError>;
    async fn delete(
        &self,
        id: &TypedUuid<AccessGroupId>,
    ) -> Result<Option<AccessGroup<T>>, StoreError>;
}

#[derive(Debug, Default, PartialEq)]
pub struct MapperFilter {
    pub id: Option<Vec<TypedUuid<MapperId>>>,
    pub name: Option<Vec<String>>,
    pub depleted: bool,
    pub expired: bool,
    pub deleted: bool,
    pub kind: Option<MapperKind>,
    pub group_id: Option<Vec<TypedUuid<AccessGroupId>>>,
}

impl MapperFilter {
    pub fn id(mut self, id: Option<Vec<TypedUuid<MapperId>>>) -> Self {
        self.id = id;
        self
    }

    pub fn name(mut self, name: Option<Vec<String>>) -> Self {
        self.name = name;
        self
    }

    pub fn depleted(mut self, depleted: bool) -> Self {
        self.depleted = depleted;
        self
    }

    pub fn expired(mut self, expired: bool) -> Self {
        self.expired = expired;
        self
    }

    pub fn kind(mut self, kind: Option<MapperKind>) -> Self {
        self.kind = kind;
        self
    }

    pub fn group_id(mut self, group_id: Option<Vec<TypedUuid<AccessGroupId>>>) -> Self {
        self.group_id = group_id;
        self
    }

    pub fn deleted(mut self, deleted: bool) -> Self {
        self.deleted = deleted;
        self
    }
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MapperStore {
    async fn get(
        &self,
        id: &TypedUuid<MapperId>,
        depleted: bool,
        deleted: bool,
    ) -> Result<Option<Mapper>, StoreError>;
    async fn list(
        &self,
        filter: MapperFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<Mapper>, StoreError>;
    async fn upsert(&self, new_mapper: &NewMapper) -> Result<Mapper, StoreError>;
    async fn delete(&self, id: &TypedUuid<MapperId>) -> Result<Option<Mapper>, StoreError>;
}

#[derive(Debug, Default, PartialEq)]
pub struct MapperEventFilter {
    pub id: Option<Vec<TypedUuid<MapperEventId>>>,
    pub mapper_id: Option<Vec<TypedUuid<MapperId>>>,
    pub source: Option<MapperSource>,
    pub event: Option<MapperEventKind>,
}

impl MapperEventFilter {
    pub fn mapper_id(mut self, mapper_id: Option<Vec<TypedUuid<MapperId>>>) -> Self {
        self.mapper_id = mapper_id;
        self
    }

    pub fn source(mut self, source: Option<MapperSource>) -> Self {
        self.source = source;
        self
    }

    pub fn event(mut self, event: Option<MapperEventKind>) -> Self {
        self.event = event;
        self
    }
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait MapperEventStore {
    async fn record(&self, event: &NewMapperEvent) -> Result<MapperEvent, StoreError>;
    async fn list(
        &self,
        filter: MapperEventFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MapperEvent>, StoreError>;
}

#[derive(Debug, Default, PartialEq)]
pub struct LinkRequestFilter {
    pub id: Option<Vec<TypedUuid<LinkRequestId>>>,
    pub provider_id: Option<Vec<TypedUuid<UserProviderId>>>,
    pub user_id: Option<Vec<Uuid>>,
    pub expired: bool,
    pub completed: bool,
}

#[cfg_attr(feature = "mock", automock)]
#[async_trait]
pub trait LinkRequestStore {
    async fn get(
        &self,
        id: &TypedUuid<LinkRequestId>,
        expired: bool,
        completed: bool,
    ) -> Result<Option<LinkRequest>, StoreError>;
    async fn list(
        &self,
        filter: LinkRequestFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<LinkRequest>, StoreError>;
    async fn upsert(&self, request: &NewLinkRequest) -> Result<LinkRequest, StoreError>;
}
