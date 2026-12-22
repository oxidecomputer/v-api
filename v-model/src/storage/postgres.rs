// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_bb8_diesel::{AsyncRunQueryDsl, ConnectionError, ConnectionManager};
use async_trait::async_trait;
use bb8::Pool;
use chrono::{DateTime, Utc};
use diesel::{
    ExpressionMethods, OptionalExtension as OptionalExtension2, PgArrayExpressionMethods,
    insert_into, pg::PgConnection, query_dsl::QueryDsl, update, upsert::excluded,
};
use newtype_uuid::{GenericUuid, TypedUuid};
use std::{collections::BTreeMap, time::Duration};
use thiserror::Error;
use tracing::instrument;
use uuid::Uuid;

use crate::{
    AccessGroup, AccessGroupId, AccessToken, AccessTokenId, ApiKey, ApiKeyId, ApiUser,
    ApiUserContactEmail, ApiUserInfo, ApiUserProvider, LinkRequest, LinkRequestId, LoginAttempt,
    LoginAttemptId, MagicLink, MagicLinkAttempt, MagicLinkAttemptId, MagicLinkId,
    MagicLinkRedirectUri, MagicLinkRedirectUriId, MagicLinkSecret, MagicLinkSecretId, Mapper,
    MapperEvent, MapperId, NewAccessGroup, NewAccessToken, NewApiKey, NewApiUser,
    NewApiUserContactEmail, NewApiUserProvider, NewLinkRequest, NewLoginAttempt, NewMagicLink,
    NewMagicLinkAttempt, NewMagicLinkRedirectUri, NewMagicLinkSecret, NewMapper, NewMapperEvent,
    NewOAuthClient, NewOAuthClientAssertion, NewOAuthClientKey, NewOAuthClientRedirectUri,
    NewOAuthClientSecret, NewServiceAccount, NewServiceAccountToken, OAuthClient,
    OAuthClientAssertion, OAuthClientId, OAuthClientKey, OAuthClientKeyId, OAuthClientRedirectUri,
    OAuthClientSecret, OAuthRedirectUriId, OAuthSecretId, ServiceAccount, ServiceAccountToken,
    ServiceAccountTokenId, UserContactEmailId, UserId, UserProviderId,
    db::{
        AccessGroupModel, ApiKeyModel, ApiUserAccessTokenModel, ApiUserContactEmailModel,
        ApiUserModel, ApiUserProviderModel, LinkRequestModel, LoginAttemptModel,
        MagicLinkAttemptModel, MagicLinkModel, MagicLinkRedirectUriModel, MagicLinkSecretModel,
        MapperEventModel, MapperModel, OAuthClientAssertionModel, OAuthClientKeyModel,
        OAuthClientModel, OAuthClientRedirectUriModel, OAuthClientSecretModel, ServiceAccountModel,
        ServiceAccountTokenModel,
    },
    permissions::Permission,
    schema::{
        access_groups, api_key, api_user, api_user_access_token, api_user_contact_email,
        api_user_provider, link_request, login_attempt, magic_link_attempt, magic_link_client,
        magic_link_client_redirect_uri, magic_link_client_secret, mapper, mapper_event,
        oauth_client, oauth_client_assertion, oauth_client_key, oauth_client_redirect_uri,
        oauth_client_secret, service_account, service_account_token,
    },
    schema_ext::{LoginAttemptState, MagicLinkAttemptState},
    storage::{LinkRequestFilter, LinkRequestStore, StoreError},
};

use super::{
    AccessGroupFilter, AccessGroupStore, AccessTokenFilter, AccessTokenStore, ApiKeyFilter,
    ApiKeyStore, ApiUserContactEmailFilter, ApiUserContactEmailStore, ApiUserFilter,
    ApiUserProviderFilter, ApiUserProviderStore, ApiUserStore, ListPagination, LoginAttemptFilter,
    LoginAttemptStore, MagicLinkAttemptFilter, MagicLinkAttemptStore, MagicLinkFilter,
    MagicLinkRedirectUriStore, MagicLinkSecretStore, MagicLinkStore, MapperEventFilter,
    MapperEventStore, MapperFilter, MapperStore, OAuthClientAssertionStore, OAuthClientFilter,
    OAuthClientKeyFilter, OAuthClientKeyStore, OAuthClientRedirectUriStore, OAuthClientSecretStore,
    OAuthClientStore, ServiceAccountStore, ServiceAccountTokenFilter, ServiceAccountTokenStore,
};

pub type DbPool = Pool<ConnectionManager<PgConnection>>;

#[derive(Clone)]
pub struct PostgresStore {
    pub pool: DbPool,
}

#[derive(Debug, Error)]
pub enum PostgresError {
    #[error("Database connection failed")]
    Connection(ConnectionError),
}

impl From<ConnectionError> for PostgresError {
    fn from(error: ConnectionError) -> Self {
        PostgresError::Connection(error)
    }
}

impl PostgresStore {
    pub async fn new(url: &str) -> Result<Self, PostgresError> {
        let manager = ConnectionManager::<PgConnection>::new(url);

        Ok(Self {
            pool: Pool::builder()
                .max_size(50)
                .connection_timeout(Duration::from_secs(5))
                .build(manager)
                .await?,
        })
    }
}

impl From<DbPool> for PostgresStore {
    fn from(value: DbPool) -> Self {
        Self { pool: value }
    }
}

#[async_trait]
impl<T> ApiUserStore<T> for PostgresStore
where
    T: Permission,
{
    #[instrument(name = "ApiUserStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<UserId>,
        deleted: bool,
    ) -> Result<Option<ApiUserInfo<T>>, StoreError> {
        let user = ApiUserStore::list(
            self,
            ApiUserFilter {
                id: Some(vec![*id]),
                email: None,
                groups: None,
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;
        Ok(user.into_iter().nth(0))
    }

    #[instrument(name = "ApiUserStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: ApiUserFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserInfo<T>>, StoreError> {
        tracing::trace!("Lookup api users");

        let mut query = api_user::table
            .left_join(api_user_provider::table)
            .left_join(api_user_contact_email::table)
            .into_boxed();

        let ApiUserFilter {
            id,
            email,
            groups,
            deleted,
        } = filter;

        if let Some(id) = id {
            query =
                query.filter(api_user::id.eq_any(id.into_iter().map(|id| id.into_untyped_uuid())));
        }

        if let Some(email) = email {
            query = query.filter(api_user_provider::emails.overlaps_with(email));
        }

        if let Some(groups) = groups {
            query = query.filter(
                api_user::groups.overlaps_with(
                    groups
                        .into_iter()
                        .map(|id| id.into_untyped_uuid())
                        .collect::<Vec<_>>(),
                ),
            );
        }

        if !deleted {
            query = query.filter(api_user::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(api_user::created_at.asc())
            .get_results_async::<(
                ApiUserModel<T>,
                Option<ApiUserProviderModel>,
                Option<ApiUserContactEmailModel>,
            )>(&*self.pool.get().await?)
            .await?;

        let users = results
            .into_iter()
            .fold(
                BTreeMap::new(),
                |mut acc, (user, provider, contact_email)| {
                    let (_, providers, _): &mut (
                        ApiUser<T>,
                        Vec<ApiUserProvider>,
                        Option<ApiUserContactEmail>,
                    ) = acc.entry(user.id).or_insert_with(|| {
                        (
                            user.into(),
                            vec![],
                            contact_email.map(|contact| contact.into()),
                        )
                    });

                    if let Some(provider) = provider {
                        providers.push(provider.into());
                    }

                    acc
                },
            )
            .into_values()
            .map(|(user, providers, email)| ApiUserInfo {
                user,
                email,
                providers,
            })
            .collect::<Vec<_>>();

        tracing::trace!(count = ?users.len(), "Found api users");

        Ok(users)
    }

    #[instrument(name = "ApiUserStore::create", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn create(&self, user: NewApiUser<T>) -> Result<ApiUserInfo<T>, StoreError> {
        insert_into(api_user::dsl::api_user)
            .values((
                api_user::id.eq(user.id.into_untyped_uuid()),
                api_user::permissions.eq(user.permissions.clone()),
                api_user::groups.eq(user
                    .groups
                    .into_iter()
                    .map(|g| g.into_untyped_uuid())
                    .collect::<Vec<_>>()),
            ))
            .execute_async(&*self.pool.get().await?)
            .await?;

        Ok(ApiUserStore::get(self, &user.id, false).await?.unwrap())
    }

    #[instrument(name = "ApiUserStore::update", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn update(
        &self,
        user: NewApiUser<T>,
        expected_generation: i64,
    ) -> Result<Option<ApiUserInfo<T>>, StoreError> {
        let updated = update(api_user::dsl::api_user)
            .filter(api_user::id.eq(user.id.into_untyped_uuid()))
            .filter(api_user::generation.eq(expected_generation))
            .filter(api_user::deleted_at.is_null())
            .set((
                api_user::permissions.eq(user.permissions.clone()),
                api_user::groups.eq(user
                    .groups
                    .into_iter()
                    .map(|g| g.into_untyped_uuid())
                    .collect::<Vec<_>>()),
                api_user::generation.eq(api_user::generation + 1),
            ))
            .execute_async(&*self.pool.get().await?)
            .await?;

        match updated {
            0 => Ok(None),
            _ => ApiUserStore::get(self, &user.id, false).await,
        }
    }

    #[instrument(name = "ApiUserStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(&self, id: &TypedUuid<UserId>) -> Result<Option<ApiUserInfo<T>>, StoreError> {
        let _ = update(api_user::dsl::api_user)
            .filter(api_user::id.eq(id.into_untyped_uuid()))
            .set((
                api_user::deleted_at.eq(Utc::now()),
                api_user::generation.eq(api_user::generation + 1),
            ))
            .execute_async(&*self.pool.get().await?)
            .await?;

        ApiUserStore::get(self, id, true).await
    }
}

#[async_trait]
impl<T> ApiKeyStore<T> for PostgresStore
where
    T: Permission,
{
    #[instrument(name = "ApiKeyStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<ApiKeyId>,
        deleted: bool,
    ) -> Result<Option<ApiKey<T>>, StoreError> {
        let mut query = api_key::dsl::api_key
            .into_boxed()
            .filter(api_key::id.eq(id.into_untyped_uuid()));

        if !deleted {
            query = query.filter(api_key::deleted_at.is_null());
        }

        let result = query
            .get_result_async::<ApiKeyModel<T>>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|key| key.into()))
    }

    #[instrument(name = "ApiKeyStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: ApiKeyFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiKey<T>>, StoreError> {
        tracing::trace!("Lookup api keys");

        let mut query = api_key::dsl::api_key.into_boxed();

        let ApiKeyFilter {
            id,
            api_user_id,
            key_signature,
            expired,
            deleted,
        } = filter;

        if let Some(id) = id {
            query =
                query.filter(api_key::id.eq_any(id.into_iter().map(|key| key.into_untyped_uuid())));
        }

        if let Some(api_user_id) = api_user_id {
            query = query.filter(
                api_key::api_user_id
                    .eq_any(api_user_id.into_iter().map(|user| user.into_untyped_uuid())),
            );
        }

        if let Some(key_signature) = key_signature {
            query = query.filter(api_key::key_signature.eq_any(key_signature));
        }

        if !expired {
            query = query.filter(api_key::expires_at.gt(Utc::now()));
        }

        if !deleted {
            query = query.filter(api_key::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(api_key::created_at.desc())
            .get_results_async::<ApiKeyModel<T>>(&*self.pool.get().await?)
            .await?;

        tracing::trace!(count = ?results.len(), "Found api keys");

        Ok(results.into_iter().map(|token| token.into()).collect())
    }

    #[instrument(name = "ApiKeyStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, key: NewApiKey<T>) -> Result<ApiKey<T>, StoreError> {
        let key_m: ApiKeyModel<T> = insert_into(api_key::dsl::api_key)
            .values((
                api_key::id.eq(key.id.into_untyped_uuid()),
                api_key::api_user_id.eq(key.user_id.into_untyped_uuid()),
                api_key::key_signature.eq(key.key_signature.clone()),
                api_key::expires_at.eq(key.expires_at),
                api_key::permissions.eq(key.permission_boundary),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(key_m.into())
    }

    #[instrument(name = "ApiKeyStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(&self, id: &TypedUuid<ApiKeyId>) -> Result<Option<ApiKey<T>>, StoreError> {
        let _ = update(api_key::dsl::api_key)
            .filter(api_key::id.eq(id.into_untyped_uuid()))
            .set(api_key::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        ApiKeyStore::get(self, id, true).await
    }
}

#[async_trait]
impl ApiUserContactEmailStore for PostgresStore {
    #[instrument(name = "ApiUserContactEmailStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<UserContactEmailId>,
        deleted: bool,
    ) -> Result<Option<ApiUserContactEmail>, StoreError> {
        let user = ApiUserContactEmailStore::list(
            self,
            ApiUserContactEmailFilter {
                id: Some(vec![*id]),
                api_user_id: None,
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;
        Ok(user.into_iter().nth(0))
    }

    #[instrument(name = "ApiUserContactEmailStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: ApiUserContactEmailFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserContactEmail>, StoreError> {
        tracing::trace!("Lookup email contacts");

        let mut query = api_user_contact_email::table.into_boxed();

        let ApiUserContactEmailFilter {
            id,
            api_user_id,
            deleted,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                api_user_contact_email::id
                    .eq_any(id.into_iter().map(|provider| provider.into_untyped_uuid())),
            );
        }

        if let Some(api_user_id) = api_user_id {
            query = query.filter(
                api_user_contact_email::api_user_id
                    .eq_any(api_user_id.into_iter().map(|user| user.into_untyped_uuid())),
            );
        }

        if !deleted {
            query = query.filter(api_user_contact_email::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(api_user_contact_email::created_at.desc())
            .get_results_async::<ApiUserContactEmailModel>(&*self.pool.get().await?)
            .await?;

        tracing::trace!(count = ?results.len(), "Found email contacts");

        Ok(results
            .into_iter()
            .map(|provider| provider.into())
            .collect())
    }

    #[instrument(name = "ApiUserContactEmailStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(
        &self,
        new_contact_email: NewApiUserContactEmail,
    ) -> Result<ApiUserContactEmail, StoreError> {
        let contact_email_model: ApiUserContactEmailModel =
            insert_into(api_user_contact_email::table)
                .values((
                    api_user_contact_email::id.eq(new_contact_email.id.into_untyped_uuid()),
                    api_user_contact_email::api_user_id
                        .eq(new_contact_email.user_id.into_untyped_uuid()),
                    api_user_contact_email::email.eq(new_contact_email.email),
                ))
                .on_conflict(api_user_contact_email::api_user_id)
                .do_update()
                .set((api_user_contact_email::email.eq(excluded(api_user_contact_email::email)),))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(contact_email_model.into())
    }

    #[instrument(name = "ApiUserContactEmailStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<UserContactEmailId>,
    ) -> Result<Option<ApiUserContactEmail>, StoreError> {
        let _ = update(api_user_contact_email::table)
            .filter(api_user_contact_email::id.eq(id.into_untyped_uuid()))
            .set(api_user_contact_email::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        ApiUserContactEmailStore::get(self, id, true).await
    }
}

#[async_trait]
impl ApiUserProviderStore for PostgresStore {
    #[instrument(name = "ApiUserProviderStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<UserProviderId>,
        deleted: bool,
    ) -> Result<Option<ApiUserProvider>, StoreError> {
        let user = ApiUserProviderStore::list(
            self,
            ApiUserProviderFilter {
                id: Some(vec![*id]),
                api_user_id: None,
                provider: None,
                provider_id: None,
                email: None,
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;
        Ok(user.into_iter().nth(0))
    }

    #[instrument(name = "ApiUserProviderStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: ApiUserProviderFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ApiUserProvider>, StoreError> {
        let mut query = api_user_provider::dsl::api_user_provider.into_boxed();

        let ApiUserProviderFilter {
            id,
            api_user_id,
            provider,
            provider_id,
            email,
            deleted,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                api_user_provider::id
                    .eq_any(id.into_iter().map(|provider| provider.into_untyped_uuid())),
            );
        }

        if let Some(api_user_id) = api_user_id {
            query = query.filter(
                api_user_provider::api_user_id
                    .eq_any(api_user_id.into_iter().map(|user| user.into_untyped_uuid())),
            );
        }

        if let Some(provider) = provider {
            query = query.filter(api_user_provider::provider.eq_any(provider));
        }

        if let Some(provider_id) = provider_id {
            query = query.filter(api_user_provider::provider_id.eq_any(provider_id));
        }

        if let Some(email) = email {
            query = query.filter(api_user_provider::emails.contains(email));
        }

        if !deleted {
            query = query.filter(api_user_provider::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(api_user_provider::created_at.desc())
            .get_results_async::<ApiUserProviderModel>(&*self.pool.get().await?)
            .await?;

        Ok(results
            .into_iter()
            .map(|provider| provider.into())
            .collect())
    }

    #[instrument(name = "ApiUserProviderStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, provider: NewApiUserProvider) -> Result<ApiUserProvider, StoreError> {
        tracing::trace!(id = ?provider.id, api_user_id = ?provider.user_id, provider = ?provider, "Inserting user provider");

        let provider_m: ApiUserProviderModel =
            insert_into(api_user_provider::dsl::api_user_provider)
                .values((
                    api_user_provider::id.eq(provider.id.into_untyped_uuid()),
                    api_user_provider::api_user_id.eq(provider.user_id.into_untyped_uuid()),
                    api_user_provider::provider.eq(provider.provider),
                    api_user_provider::provider_id.eq(provider.provider_id),
                    api_user_provider::emails.eq(provider.emails),
                    api_user_provider::display_names.eq(provider.display_names),
                ))
                .on_conflict(api_user_provider::id)
                .do_update()
                .set((
                    api_user_provider::emails.eq(excluded(api_user_provider::emails)),
                    api_user_provider::display_names.eq(excluded(api_user_provider::display_names)),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(provider_m.into())
    }

    #[instrument(name = "ApiUserProviderStore::transfer", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn transfer(
        &self,
        provider: NewApiUserProvider,
        current_api_user_id: TypedUuid<UserId>,
    ) -> Result<ApiUserProvider, StoreError> {
        tracing::trace!(id = ?provider.id, api_user_id = ?provider.user_id, provider = ?provider, "Updating user provider");

        let provider_m: ApiUserProviderModel = update(api_user_provider::dsl::api_user_provider)
            .set((api_user_provider::api_user_id.eq(provider.user_id.into_untyped_uuid()),))
            .filter(api_user_provider::id.eq(provider.id.into_untyped_uuid()))
            .filter(api_user_provider::api_user_id.eq(current_api_user_id.into_untyped_uuid()))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(provider_m.into())
    }

    #[instrument(name = "ApiUserProviderStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<UserProviderId>,
    ) -> Result<Option<ApiUserProvider>, StoreError> {
        let _ = update(api_user_provider::dsl::api_user_provider)
            .filter(api_user_provider::id.eq(id.into_untyped_uuid()))
            .filter(api_user_provider::deleted_at.is_null())
            .set(api_user_provider::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        ApiUserProviderStore::get(self, id, true).await
    }
}

#[async_trait]
impl AccessTokenStore for PostgresStore {
    #[instrument(name = "AccessTokenStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<AccessTokenId>,
        revoked: bool,
    ) -> Result<Option<AccessToken>, StoreError> {
        let mut query = api_user_access_token::dsl::api_user_access_token
            .into_boxed()
            .filter(api_user_access_token::id.eq(id.into_untyped_uuid()));

        if !revoked {
            query = query.filter(api_user_access_token::revoked_at.is_null());
        }

        let result = query
            .get_result_async::<ApiUserAccessTokenModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|token| token.into()))
    }

    #[instrument(name = "AccessTokenStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: AccessTokenFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<AccessToken>, StoreError> {
        let mut query = api_user_access_token::dsl::api_user_access_token.into_boxed();

        let AccessTokenFilter {
            id,
            api_user_id,
            revoked,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                api_user_access_token::id
                    .eq_any(id.into_iter().map(|token| token.into_untyped_uuid())),
            );
        }

        if let Some(api_user_id) = api_user_id {
            query = query.filter(
                api_user_access_token::api_user_id
                    .eq_any(api_user_id.into_iter().map(|user| user.into_untyped_uuid())),
            );
        }

        if !revoked {
            query = query.filter(api_user_access_token::revoked_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(api_user_access_token::created_at.desc())
            .get_results_async::<ApiUserAccessTokenModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|token| token.into()).collect())
    }

    #[instrument(name = "AccessTokenStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, token: NewAccessToken) -> Result<AccessToken, StoreError> {
        let token_m: ApiUserAccessTokenModel =
            insert_into(api_user_access_token::dsl::api_user_access_token)
                .values((
                    api_user_access_token::id.eq(token.id.into_untyped_uuid()),
                    api_user_access_token::api_user_id.eq(token.user_id.into_untyped_uuid()),
                    api_user_access_token::revoked_at.eq(token.revoked_at),
                ))
                .on_conflict(api_user_access_token::id)
                .do_update()
                .set((api_user_access_token::revoked_at
                    .eq(excluded(api_user_access_token::revoked_at)),))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(token_m.into())
    }

    async fn revoke(&self, filter: AccessTokenFilter) -> Result<usize, StoreError> {
        let mut query = update(api_user_access_token::table).into_boxed();

        let AccessTokenFilter {
            id,
            api_user_id,
            // The revoked filter in this context is not useful as we do not
            // revoke already revoked tokens
            revoked: _,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                api_user_access_token::id
                    .eq_any(id.into_iter().map(|token| token.into_untyped_uuid())),
            );
        }

        if let Some(api_user_id) = api_user_id {
            query = query.filter(
                api_user_access_token::api_user_id
                    .eq_any(api_user_id.into_iter().map(|user| user.into_untyped_uuid())),
            );
        }

        Ok(query
            .filter(api_user_access_token::revoked_at.is_null())
            .set(api_user_access_token::revoked_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?)
    }
}

#[async_trait]
impl LoginAttemptStore for PostgresStore {
    #[instrument(name = "LoginAttemptStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<LoginAttemptId>,
    ) -> Result<Option<LoginAttempt>, StoreError> {
        let query = login_attempt::dsl::login_attempt
            .into_boxed()
            .filter(login_attempt::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<LoginAttemptModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|attempt| attempt.into()))
    }

    #[instrument(name = "LoginAttemptStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: LoginAttemptFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<LoginAttempt>, StoreError> {
        let mut query = login_attempt::dsl::login_attempt.into_boxed();

        let LoginAttemptFilter {
            id,
            client_id,
            attempt_state,
            authz_code,
            provider,
            device_code,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                login_attempt::id.eq_any(id.into_iter().map(|attempt| attempt.into_untyped_uuid())),
            );
        }

        if let Some(client_id) = client_id {
            query = query.filter(
                login_attempt::client_id.eq_any(
                    client_id
                        .into_iter()
                        .map(|client| client.into_untyped_uuid()),
                ),
            );
        }

        if let Some(attempt_state) = attempt_state {
            query = query.filter(login_attempt::attempt_state.eq_any(attempt_state));
        }

        if let Some(authz_code) = authz_code {
            query = query.filter(login_attempt::authz_code.eq_any(authz_code));
        }

        if let Some(provider) = provider {
            query = query.filter(login_attempt::provider.eq_any(provider));
        }

        if let Some(device_code) = device_code {
            query = query.filter(login_attempt::device_code.eq_any(device_code));
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(login_attempt::created_at.desc())
            .get_results_async::<LoginAttemptModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }

    #[instrument(name = "LoginAttemptStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, attempt: NewLoginAttempt) -> Result<LoginAttempt, StoreError> {
        let attempt_m: LoginAttemptModel = insert_into(login_attempt::dsl::login_attempt)
            .values((
                login_attempt::id.eq(attempt.id.into_untyped_uuid()),
                login_attempt::attempt_state.eq(attempt.attempt_state),
                login_attempt::client_id.eq(attempt.client_id.into_untyped_uuid()),
                login_attempt::redirect_uri.eq(attempt.redirect_uri),
                login_attempt::state.eq(attempt.state),
                login_attempt::pkce_challenge.eq(attempt.pkce_challenge),
                login_attempt::pkce_challenge_method.eq(attempt.pkce_challenge_method),
                login_attempt::authz_code.eq(attempt.authz_code),
                login_attempt::expires_at.eq(attempt.expires_at),
                login_attempt::error.eq(attempt.error),
                login_attempt::provider.eq(attempt.provider),
                login_attempt::provider_pkce_verifier.eq(attempt.provider_pkce_verifier),
                login_attempt::provider_authz_code.eq(attempt.provider_authz_code),
                login_attempt::provider_error.eq(attempt.provider_error),
                login_attempt::scope.eq(attempt.scope),
                login_attempt::grant_type.eq(attempt.grant_type),
                login_attempt::device_code.eq(attempt.device_code),
                login_attempt::provider_device_code.eq(attempt.provider_device_code),
            ))
            .on_conflict(login_attempt::id)
            .do_update()
            .set((
                login_attempt::attempt_state.eq(excluded(login_attempt::attempt_state)),
                login_attempt::authz_code.eq(excluded(login_attempt::authz_code)),
                login_attempt::expires_at.eq(excluded(login_attempt::expires_at)),
                login_attempt::error.eq(excluded(login_attempt::error)),
                login_attempt::provider_authz_code.eq(excluded(login_attempt::provider_authz_code)),
                login_attempt::provider_error.eq(excluded(login_attempt::provider_error)),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(attempt_m.into())
    }

    #[instrument(name = "LoginAttemptStore::update_if_state", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn update_if_state(
        &self,
        attempt: NewLoginAttempt,
        expected_state: LoginAttemptState,
    ) -> Result<LoginAttempt, StoreError> {
        let conn = self.pool.get().await?;
        let result: Option<LoginAttemptModel> = update(
            login_attempt::dsl::login_attempt
                .filter(login_attempt::id.eq(attempt.id.into_untyped_uuid()))
                .filter(login_attempt::attempt_state.eq(expected_state)),
        )
        .set((
            login_attempt::attempt_state.eq(attempt.attempt_state),
            login_attempt::authz_code.eq(attempt.authz_code),
            login_attempt::expires_at.eq(attempt.expires_at),
            login_attempt::error.eq(attempt.error),
            login_attempt::provider_authz_code.eq(attempt.provider_authz_code),
            login_attempt::provider_error.eq(attempt.provider_error),
            login_attempt::device_code.eq(attempt.device_code),
            login_attempt::provider_device_code.eq(attempt.provider_device_code),
        ))
        .get_result_async::<LoginAttemptModel>(&*conn)
        .await
        .optional()?;

        match result {
            Some(attempt) => Ok(LoginAttempt::from(attempt)),
            None => Err(StoreError::InvariantFailed(format!(
                "Login attempt {} is not in expected state for transition to {}",
                attempt.id, attempt.attempt_state,
            ))),
        }
    }
}

#[async_trait]
impl OAuthClientStore for PostgresStore {
    #[instrument(name = "OAuthClientStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientId>,
        deleted: bool,
    ) -> Result<Option<OAuthClient>, StoreError> {
        let client = OAuthClientStore::list(
            self,
            OAuthClientFilter {
                id: Some(vec![*id]),
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(client.into_iter().nth(0))
    }

    #[instrument(name = "OAuthClientStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: OAuthClientFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<OAuthClient>, StoreError> {
        let mut query = oauth_client::dsl::oauth_client
            .left_join(oauth_client_secret::table)
            .left_join(oauth_client_redirect_uri::table)
            .left_join(oauth_client_key::table)
            .into_boxed();

        let OAuthClientFilter { id, deleted } = filter;

        if let Some(id) = id {
            query = query.filter(
                oauth_client::id.eq_any(id.into_iter().map(|client| client.into_untyped_uuid())),
            );
        }

        if !deleted {
            query = query.filter(oauth_client::deleted_at.is_null());
        }

        let clients = query
            .order(oauth_client::created_at.desc())
            .load_async::<(
                OAuthClientModel,
                Option<OAuthClientSecretModel>,
                Option<OAuthClientRedirectUriModel>,
                Option<OAuthClientKeyModel>,
            )>(&*self.pool.get().await?)
            .await?
            .into_iter()
            .fold(
                BTreeMap::new(),
                |mut clients, (client, secret, redirect, key)| {
                    // The joins produce a row per secret x redirect uri x key combination, so
                    // each list is keyed by id to drop the duplicate entries
                    let value = clients.entry(client.id).or_insert((
                        client,
                        BTreeMap::<Uuid, OAuthClientSecret>::new(),
                        BTreeMap::<Uuid, OAuthClientRedirectUri>::new(),
                        BTreeMap::<Uuid, OAuthClientKey>::new(),
                    ));

                    // Only include secrets that have not been deleted
                    if let Some(secret) = secret
                        && secret.deleted_at.is_none()
                    {
                        value.1.entry(secret.id).or_insert_with(|| secret.into());
                    }

                    // Only include redirect URIs that have not been deleted
                    if let Some(redirect) = redirect
                        && redirect.deleted_at.is_none()
                    {
                        value
                            .2
                            .entry(redirect.id)
                            .or_insert_with(|| redirect.into());
                    }

                    // Only include keys that have not been deleted
                    if let Some(key) = key
                        && key.deleted_at.is_none()
                    {
                        value.3.entry(key.id).or_insert_with(|| key.into());
                    }

                    clients
                },
            )
            .into_iter()
            .map(|(_, (client, secrets, redirect_uris, keys))| {
                OAuthClient::new(
                    client,
                    secrets.into_values().collect(),
                    redirect_uris.into_values().collect(),
                    keys.into_values().collect(),
                )
            })
            .skip(pagination.offset as usize)
            .take(pagination.limit as usize)
            .collect::<Vec<_>>();

        Ok(clients)
    }

    #[instrument(name = "OAuthClientStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, client: NewOAuthClient) -> Result<OAuthClient, StoreError> {
        let client_m: OAuthClientModel = insert_into(oauth_client::dsl::oauth_client)
            .values(oauth_client::id.eq(client.id.into_untyped_uuid()))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(client_m.into())
    }

    #[instrument(name = "OAuthClientStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<OAuthClientId>,
    ) -> Result<Option<OAuthClient>, StoreError> {
        let _ = update(oauth_client::dsl::oauth_client)
            .filter(oauth_client::id.eq(id.into_untyped_uuid()))
            .set(oauth_client::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        OAuthClientStore::get(self, id, true).await
    }
}

#[async_trait]
impl<T> ServiceAccountStore<T> for PostgresStore
where
    T: Permission,
{
    #[instrument(name = "ServiceAccountStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientId>,
    ) -> Result<Option<ServiceAccount<T>>, StoreError> {
        let account = service_account::dsl::service_account
            .filter(service_account::id.eq(id.into_untyped_uuid()))
            .get_result_async::<ServiceAccountModel<T>>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(account.map(|account| account.into()))
    }

    #[instrument(name = "ServiceAccountStore::create", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn create(&self, account: NewServiceAccount<T>) -> Result<ServiceAccount<T>, StoreError> {
        let account_m: ServiceAccountModel<T> = insert_into(service_account::dsl::service_account)
            .values((
                service_account::id.eq(account.id.into_untyped_uuid()),
                service_account::permissions.eq(account.permissions),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(account_m.into())
    }

    #[instrument(name = "ServiceAccountStore::update", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn update(
        &self,
        account: NewServiceAccount<T>,
        expected_generation: i64,
    ) -> Result<Option<ServiceAccount<T>>, StoreError> {
        let account_m: Option<ServiceAccountModel<T>> =
            update(service_account::dsl::service_account)
                .filter(service_account::id.eq(account.id.into_untyped_uuid()))
                .filter(service_account::generation.eq(expected_generation))
                .set((
                    service_account::permissions.eq(account.permissions),
                    service_account::generation.eq(service_account::generation + 1),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await
                .optional()?;

        Ok(account_m.map(|account| account.into()))
    }
}

#[async_trait]
impl ServiceAccountTokenStore for PostgresStore {
    #[instrument(name = "ServiceAccountTokenStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<ServiceAccountTokenId>,
        revoked: bool,
    ) -> Result<Option<ServiceAccountToken>, StoreError> {
        let mut query = service_account_token::dsl::service_account_token
            .into_boxed()
            .filter(service_account_token::id.eq(id.into_untyped_uuid()));

        if !revoked {
            query = query.filter(service_account_token::revoked_at.is_null());
        }

        let token = query
            .get_result_async::<ServiceAccountTokenModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(token.map(|token| token.into()))
    }

    #[instrument(name = "ServiceAccountTokenStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: ServiceAccountTokenFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<ServiceAccountToken>, StoreError> {
        let mut query = service_account_token::dsl::service_account_token.into_boxed();

        let ServiceAccountTokenFilter {
            oauth_client_id,
            revoked,
            expired,
        } = filter;

        if let Some(oauth_client_id) = oauth_client_id {
            query = query.filter(
                service_account_token::oauth_client_id
                    .eq_any(oauth_client_id.into_iter().map(|id| id.into_untyped_uuid())),
            );
        }

        if !revoked {
            query = query.filter(service_account_token::revoked_at.is_null());
        }

        if !expired {
            query = query.filter(service_account_token::expires_at.gt(Utc::now()));
        }

        let tokens = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(service_account_token::created_at.desc())
            .get_results_async::<ServiceAccountTokenModel>(&*self.pool.get().await?)
            .await?;

        Ok(tokens.into_iter().map(|token| token.into()).collect())
    }

    #[instrument(name = "ServiceAccountTokenStore::create", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn create(
        &self,
        token: NewServiceAccountToken,
    ) -> Result<ServiceAccountToken, StoreError> {
        let token_m: ServiceAccountTokenModel =
            insert_into(service_account_token::dsl::service_account_token)
                .values((
                    service_account_token::id.eq(token.id.into_untyped_uuid()),
                    service_account_token::oauth_client_id
                        .eq(token.oauth_client_id.into_untyped_uuid()),
                    service_account_token::expires_at.eq(token.expires_at),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(token_m.into())
    }

    #[instrument(name = "ServiceAccountTokenStore::revoke", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn revoke(
        &self,
        id: &TypedUuid<ServiceAccountTokenId>,
    ) -> Result<Option<ServiceAccountToken>, StoreError> {
        let token_m: Option<ServiceAccountTokenModel> =
            update(service_account_token::dsl::service_account_token)
                .filter(service_account_token::id.eq(id.into_untyped_uuid()))
                .filter(service_account_token::revoked_at.is_null())
                .set(service_account_token::revoked_at.eq(Utc::now()))
                .get_result_async(&*self.pool.get().await?)
                .await
                .optional()?;

        Ok(token_m.map(|token| token.into()))
    }
}

#[async_trait]
impl OAuthClientKeyStore for PostgresStore {
    #[instrument(name = "OAuthClientKeyStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<OAuthClientKeyId>,
        deleted: bool,
    ) -> Result<Option<OAuthClientKey>, StoreError> {
        let key = OAuthClientKeyStore::list(
            self,
            OAuthClientKeyFilter {
                id: Some(vec![*id]),
                deleted,
                ..Default::default()
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(key.into_iter().nth(0))
    }

    #[instrument(name = "OAuthClientKeyStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: OAuthClientKeyFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<OAuthClientKey>, StoreError> {
        let mut query = oauth_client_key::dsl::oauth_client_key.into_boxed();

        let OAuthClientKeyFilter {
            id,
            oauth_client_id,
            thumbprint,
            deleted,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                oauth_client_key::id.eq_any(id.into_iter().map(|key| key.into_untyped_uuid())),
            );
        }

        if let Some(oauth_client_id) = oauth_client_id {
            query = query.filter(
                oauth_client_key::oauth_client_id.eq_any(
                    oauth_client_id
                        .into_iter()
                        .map(|client| client.into_untyped_uuid()),
                ),
            );
        }

        if let Some(thumbprint) = thumbprint {
            query = query.filter(oauth_client_key::thumbprint.eq_any(thumbprint));
        }

        if !deleted {
            query = query.filter(oauth_client_key::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(oauth_client_key::created_at.desc())
            .get_results_async::<OAuthClientKeyModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|key| key.into()).collect())
    }

    #[instrument(name = "OAuthClientKeyStore::insert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn insert(&self, key: NewOAuthClientKey) -> Result<OAuthClientKey, StoreError> {
        let key_m: OAuthClientKeyModel = insert_into(oauth_client_key::dsl::oauth_client_key)
            .values((
                oauth_client_key::id.eq(key.id.into_untyped_uuid()),
                oauth_client_key::oauth_client_id.eq(key.oauth_client_id.into_untyped_uuid()),
                oauth_client_key::thumbprint.eq(key.thumbprint),
                oauth_client_key::jwk.eq(key.jwk),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(key_m.into())
    }

    #[instrument(name = "OAuthClientKeyStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<OAuthClientKeyId>,
    ) -> Result<Option<OAuthClientKey>, StoreError> {
        let _ = update(oauth_client_key::dsl::oauth_client_key)
            .filter(oauth_client_key::id.eq(id.into_untyped_uuid()))
            .filter(oauth_client_key::deleted_at.is_null())
            .set(oauth_client_key::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        OAuthClientKeyStore::get(self, id, true).await
    }
}

#[async_trait]
impl OAuthClientAssertionStore for PostgresStore {
    #[instrument(name = "OAuthClientAssertionStore::record", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn record(
        &self,
        assertion: NewOAuthClientAssertion,
    ) -> Result<OAuthClientAssertion, StoreError> {
        let assertion_m: OAuthClientAssertionModel =
            insert_into(oauth_client_assertion::dsl::oauth_client_assertion)
                .values((
                    oauth_client_assertion::oauth_client_id
                        .eq(assertion.oauth_client_id.into_untyped_uuid()),
                    oauth_client_assertion::jti.eq(assertion.jti),
                    oauth_client_assertion::expires_at.eq(assertion.expires_at),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(assertion_m.into())
    }

    #[instrument(name = "OAuthClientAssertionStore::delete_expired", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete_expired(&self, before: DateTime<Utc>) -> Result<usize, StoreError> {
        Ok(
            diesel::delete(oauth_client_assertion::dsl::oauth_client_assertion)
                .filter(oauth_client_assertion::expires_at.lt(before))
                .execute_async(&*self.pool.get().await?)
                .await?,
        )
    }
}

#[async_trait]
impl OAuthClientSecretStore for PostgresStore {
    #[instrument(name = "OAuthClientSecretStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, secret: NewOAuthClientSecret) -> Result<OAuthClientSecret, StoreError> {
        let secret_m: OAuthClientSecretModel =
            insert_into(oauth_client_secret::dsl::oauth_client_secret)
                .values((
                    oauth_client_secret::id.eq(secret.id.into_untyped_uuid()),
                    oauth_client_secret::oauth_client_id
                        .eq(secret.oauth_client_id.into_untyped_uuid()),
                    oauth_client_secret::secret_signature.eq(secret.secret_signature),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(secret_m.into())
    }

    #[instrument(name = "OAuthClientSecretStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<OAuthSecretId>,
    ) -> Result<Option<OAuthClientSecret>, StoreError> {
        let _ = update(oauth_client_secret::dsl::oauth_client_secret)
            .filter(oauth_client_secret::id.eq(id.into_untyped_uuid()))
            .set(oauth_client_secret::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        let query = oauth_client_secret::dsl::oauth_client_secret
            .into_boxed()
            .filter(oauth_client_secret::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<OAuthClientSecretModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|secret| secret.into()))
    }
}

#[async_trait]
impl OAuthClientRedirectUriStore for PostgresStore {
    #[instrument(name = "OAuthClientRedirectUriStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(
        &self,
        redirect_uri: NewOAuthClientRedirectUri,
    ) -> Result<OAuthClientRedirectUri, StoreError> {
        let redirect_uri_m: OAuthClientRedirectUriModel =
            insert_into(oauth_client_redirect_uri::dsl::oauth_client_redirect_uri)
                .values((
                    oauth_client_redirect_uri::id.eq(redirect_uri.id.into_untyped_uuid()),
                    oauth_client_redirect_uri::oauth_client_id
                        .eq(redirect_uri.oauth_client_id.into_untyped_uuid()),
                    oauth_client_redirect_uri::redirect_uri.eq(redirect_uri.redirect_uri),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(redirect_uri_m.into())
    }

    #[instrument(name = "OAuthClientRedirectUriStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<OAuthRedirectUriId>,
    ) -> Result<Option<OAuthClientRedirectUri>, StoreError> {
        let _ = update(oauth_client_redirect_uri::dsl::oauth_client_redirect_uri)
            .filter(oauth_client_redirect_uri::id.eq(id.into_untyped_uuid()))
            .set(oauth_client_redirect_uri::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        let query = oauth_client_redirect_uri::dsl::oauth_client_redirect_uri
            .into_boxed()
            .filter(oauth_client_redirect_uri::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<OAuthClientRedirectUriModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|redirect| redirect.into()))
    }
}

#[async_trait]
impl MagicLinkStore for PostgresStore {
    #[instrument(name = "MagicLinkStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<MagicLinkId>,
        deleted: bool,
    ) -> Result<Option<MagicLink>, StoreError> {
        let client = MagicLinkStore::list(
            self,
            MagicLinkFilter {
                id: Some(vec![*id]),
                deleted,
                ..Default::default()
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(client.into_iter().nth(0))
    }

    #[instrument(name = "MagicLinkStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: MagicLinkFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MagicLink>, StoreError> {
        let mut query = magic_link_client::table
            .left_join(magic_link_client_secret::table)
            .left_join(magic_link_client_redirect_uri::table)
            .into_boxed();

        let MagicLinkFilter {
            id,
            signature,
            redirect_uri,
            deleted,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                magic_link_client::id
                    .eq_any(id.into_iter().map(|client| client.into_untyped_uuid())),
            );
        }

        // Deleted secrets are not included in the results
        if let Some(signature) = signature {
            query = query
                .filter(magic_link_client_secret::secret_signature.eq_any(signature))
                .filter(magic_link_client_secret::deleted_at.is_null());
        }

        // Deleted redirect URIs are not included in the results
        if let Some(redirect_uri) = redirect_uri {
            query = query
                .filter(magic_link_client_redirect_uri::redirect_uri.eq_any(redirect_uri))
                .filter(magic_link_client_redirect_uri::deleted_at.is_null());
        }

        if !deleted {
            query = query.filter(magic_link_client::deleted_at.is_null());
        }

        let clients = query
            .order(magic_link_client::created_at.desc())
            .load_async::<(
                MagicLinkModel,
                Option<MagicLinkSecretModel>,
                Option<MagicLinkRedirectUriModel>,
            )>(&*self.pool.get().await?)
            .await?
            .into_iter()
            .fold(
                BTreeMap::new(),
                |mut clients, (client, secret, redirect)| {
                    // The joins produce a row per secret x redirect uri combination, so each
                    // list is keyed by id to drop the duplicate entries
                    let value = clients.entry(client.id).or_insert((
                        client,
                        BTreeMap::<Uuid, MagicLinkSecret>::new(),
                        BTreeMap::<Uuid, MagicLinkRedirectUri>::new(),
                    ));

                    if let Some(secret) = secret {
                        value.1.entry(secret.id).or_insert_with(|| secret.into());
                    }

                    if let Some(redirect) = redirect {
                        value
                            .2
                            .entry(redirect.id)
                            .or_insert_with(|| redirect.into());
                    }

                    clients
                },
            )
            .into_iter()
            .map(|(_, (client, secrets, redirect_uris))| {
                MagicLink::new(
                    client,
                    secrets.into_values().collect(),
                    redirect_uris.into_values().collect(),
                )
            })
            .skip(pagination.offset as usize)
            .take(pagination.limit as usize)
            .collect::<Vec<_>>();

        Ok(clients)
    }

    #[instrument(name = "MagicLinkStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, client: NewMagicLink) -> Result<MagicLink, StoreError> {
        let client_m: MagicLinkModel = insert_into(magic_link_client::table)
            .values(magic_link_client::id.eq(client.id.into_untyped_uuid()))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(client_m.into())
    }

    #[instrument(name = "MagicLinkStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(&self, id: &TypedUuid<MagicLinkId>) -> Result<Option<MagicLink>, StoreError> {
        let _ = update(magic_link_client::table)
            .filter(magic_link_client::id.eq(id.into_untyped_uuid()))
            .set(magic_link_client::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        MagicLinkStore::get(self, id, true).await
    }
}

#[async_trait]
impl MagicLinkSecretStore for PostgresStore {
    #[instrument(name = "MagicLinkSecretStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, secret: NewMagicLinkSecret) -> Result<MagicLinkSecret, StoreError> {
        let secret_m: MagicLinkSecretModel = insert_into(magic_link_client_secret::table)
            .values((
                magic_link_client_secret::id.eq(secret.id.into_untyped_uuid()),
                magic_link_client_secret::magic_link_client_id
                    .eq(secret.magic_link_client_id.into_untyped_uuid()),
                magic_link_client_secret::secret_signature.eq(secret.secret_signature),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(secret_m.into())
    }

    #[instrument(name = "MagicLinkSecretStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<MagicLinkSecretId>,
    ) -> Result<Option<MagicLinkSecret>, StoreError> {
        let _ = update(magic_link_client_secret::table)
            .filter(magic_link_client_secret::id.eq(id.into_untyped_uuid()))
            .set(magic_link_client_secret::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        let query = magic_link_client_secret::table
            .into_boxed()
            .filter(magic_link_client_secret::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<MagicLinkSecretModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|secret| secret.into()))
    }
}

#[async_trait]
impl MagicLinkRedirectUriStore for PostgresStore {
    #[instrument(name = "MagicLinkRedirectUriStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(
        &self,
        redirect_uri: NewMagicLinkRedirectUri,
    ) -> Result<MagicLinkRedirectUri, StoreError> {
        let redirect_uri_m: MagicLinkRedirectUriModel =
            insert_into(magic_link_client_redirect_uri::table)
                .values((
                    magic_link_client_redirect_uri::id.eq(redirect_uri.id.into_untyped_uuid()),
                    magic_link_client_redirect_uri::magic_link_client_id
                        .eq(redirect_uri.magic_link_client_id.into_untyped_uuid()),
                    magic_link_client_redirect_uri::redirect_uri.eq(redirect_uri.redirect_uri),
                ))
                .get_result_async(&*self.pool.get().await?)
                .await?;

        Ok(redirect_uri_m.into())
    }

    #[instrument(name = "MagicLinkRedirectUriStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<MagicLinkRedirectUriId>,
    ) -> Result<Option<MagicLinkRedirectUri>, StoreError> {
        let _ = update(magic_link_client_redirect_uri::table)
            .filter(magic_link_client_redirect_uri::id.eq(id.into_untyped_uuid()))
            .set(magic_link_client_redirect_uri::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        let query = magic_link_client_redirect_uri::table
            .into_boxed()
            .filter(magic_link_client_redirect_uri::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<MagicLinkRedirectUriModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|redirect| redirect.into()))
    }
}

#[async_trait]
impl MagicLinkAttemptStore for PostgresStore {
    #[instrument(name = "MagicLinkAttemptStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<MagicLinkAttemptId>,
    ) -> Result<Option<MagicLinkAttempt>, StoreError> {
        let query = magic_link_attempt::table
            .into_boxed()
            .filter(magic_link_attempt::id.eq(id.into_untyped_uuid()));

        let result = query
            .get_result_async::<MagicLinkAttemptModel>(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(result.map(|attempt| attempt.into()))
    }

    #[instrument(name = "MagicLinkAttemptStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: MagicLinkAttemptFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MagicLinkAttempt>, StoreError> {
        let mut query = magic_link_attempt::table.into_boxed();

        let MagicLinkAttemptFilter {
            id,
            client_id,
            attempt_state,
            medium,
            channel,
            signature,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                magic_link_attempt::id
                    .eq_any(id.into_iter().map(|attempt| attempt.into_untyped_uuid())),
            );
        }

        if let Some(client_id) = client_id {
            query = query.filter(
                magic_link_attempt::magic_link_client_id.eq_any(
                    client_id
                        .into_iter()
                        .map(|client| client.into_untyped_uuid()),
                ),
            );
        }

        if let Some(attempt_state) = attempt_state {
            query = query.filter(magic_link_attempt::attempt_state.eq_any(attempt_state));
        }

        if let Some(medium) = medium {
            query = query.filter(magic_link_attempt::medium.eq_any(medium));
        }

        if let Some(channel) = channel {
            query = query.filter(magic_link_attempt::channel.eq_any(channel));
        }

        if let Some(signature) = signature {
            query = query.filter(magic_link_attempt::nonce_signature.eq_any(signature));
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(magic_link_attempt::created_at.desc())
            .get_results_async::<MagicLinkAttemptModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }

    #[instrument(name = "MagicLinkAttemptStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, attempt: NewMagicLinkAttempt) -> Result<MagicLinkAttempt, StoreError> {
        let attempt_m: MagicLinkAttemptModel = insert_into(magic_link_attempt::table)
            .values((
                magic_link_attempt::id.eq(attempt.id.into_untyped_uuid()),
                magic_link_attempt::attempt_state.eq(attempt.attempt_state),
                magic_link_attempt::magic_link_client_id
                    .eq(attempt.magic_link_client_id.into_untyped_uuid()),
                magic_link_attempt::medium.eq(attempt.medium),
                magic_link_attempt::channel.eq(attempt.channel),
                magic_link_attempt::recipient.eq(attempt.recipient),
                magic_link_attempt::redirect_uri.eq(attempt.redirect_uri),
                magic_link_attempt::scope.eq(attempt.scope),
                magic_link_attempt::nonce_signature.eq(attempt.nonce_signature),
                magic_link_attempt::expiration.eq(attempt.expiration),
            ))
            .on_conflict(magic_link_attempt::id)
            .do_update()
            .set((
                magic_link_attempt::attempt_state.eq(excluded(magic_link_attempt::attempt_state)),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(attempt_m.into())
    }

    #[instrument(name = "MagicLinkAttemptStore::transition", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn transition(
        &self,
        id: &TypedUuid<MagicLinkAttemptId>,
        signature: &str,
        from: MagicLinkAttemptState,
        to: MagicLinkAttemptState,
    ) -> Result<Option<MagicLinkAttempt>, StoreError> {
        // Attempt to transition from the previous state to the new state
        let query = update(magic_link_attempt::table)
            .filter(magic_link_attempt::id.eq(id.into_untyped_uuid()))
            .filter(magic_link_attempt::attempt_state.eq(from))
            .filter(magic_link_attempt::nonce_signature.eq(signature.to_string()))
            .filter(magic_link_attempt::expiration.gt(Utc::now()));

        let attempt_m: Option<MagicLinkAttemptModel> = query
            .set((magic_link_attempt::attempt_state.eq(to),))
            .get_result_async(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(attempt_m.map(|m| m.into()))
    }
}

#[async_trait]
impl<T> AccessGroupStore<T> for PostgresStore
where
    T: Permission,
{
    #[instrument(name = "AccessGroupStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<AccessGroupId>,
        deleted: bool,
    ) -> Result<Option<AccessGroup<T>>, StoreError> {
        let client = AccessGroupStore::list(
            self,
            AccessGroupFilter {
                id: Some(vec![*id]),
                name: None,
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(client.into_iter().nth(0))
    }

    #[instrument(name = "AccessGroupStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: AccessGroupFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<AccessGroup<T>>, StoreError> {
        let mut query = access_groups::dsl::access_groups.into_boxed();

        let AccessGroupFilter { id, name, deleted } = filter;

        if let Some(id) = id {
            query = query.filter(
                access_groups::id.eq_any(id.into_iter().map(|group| group.into_untyped_uuid())),
            );
        }

        if let Some(name) = name {
            query = query.filter(access_groups::name.eq_any(name));
        }

        if !deleted {
            query = query.filter(access_groups::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(access_groups::created_at.desc())
            .get_results_async::<AccessGroupModel<T>>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }

    #[instrument(name = "AccessGroupStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, group: &NewAccessGroup<T>) -> Result<AccessGroup<T>, StoreError> {
        let group_m: AccessGroupModel<T> = insert_into(access_groups::dsl::access_groups)
            .values((
                access_groups::id.eq(group.id.into_untyped_uuid()),
                access_groups::name.eq(group.name.clone()),
                access_groups::permissions.eq(group.permissions.clone()),
            ))
            .on_conflict(access_groups::id)
            .do_update()
            .set((
                // The name of an existing group is never changed, see AccessGroupStore::update
                access_groups::permissions.eq(excluded(access_groups::permissions)),
                access_groups::generation.eq(access_groups::generation + 1),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(group_m.into())
    }

    #[instrument(name = "AccessGroupStore::update", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn update(
        &self,
        group: &NewAccessGroup<T>,
        expected_generation: i64,
    ) -> Result<Option<AccessGroup<T>>, StoreError> {
        let group_m: Option<AccessGroupModel<T>> = update(access_groups::dsl::access_groups)
            .filter(access_groups::id.eq(group.id.into_untyped_uuid()))
            .filter(access_groups::generation.eq(expected_generation))
            .filter(access_groups::deleted_at.is_null())
            .set((
                access_groups::permissions.eq(group.permissions.clone()),
                access_groups::generation.eq(access_groups::generation + 1),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await
            .optional()?;

        Ok(group_m.map(|group| group.into()))
    }

    #[instrument(name = "AccessGroupStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(
        &self,
        id: &TypedUuid<AccessGroupId>,
    ) -> Result<Option<AccessGroup<T>>, StoreError> {
        let _ = update(access_groups::dsl::access_groups)
            .filter(access_groups::id.eq(id.into_untyped_uuid()))
            .set((
                access_groups::deleted_at.eq(Utc::now()),
                access_groups::generation.eq(access_groups::generation + 1),
            ))
            .execute_async(&*self.pool.get().await?)
            .await?;

        AccessGroupStore::get(self, id, true).await
    }
}

#[async_trait]
impl MapperStore for PostgresStore {
    #[instrument(name = "MapperStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<MapperId>,
        depleted: bool,
        deleted: bool,
    ) -> Result<Option<Mapper>, StoreError> {
        tracing::trace!("Get mapper");

        let client = MapperStore::list(
            self,
            MapperFilter {
                id: Some(vec![*id]),
                name: None,
                depleted,
                deleted,
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(client.into_iter().nth(0))
    }

    #[instrument(name = "MapperStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: MapperFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<Mapper>, StoreError> {
        tracing::trace!("Listing mappers");

        let mut query = mapper::dsl::mapper.into_boxed();

        let MapperFilter {
            id,
            name,
            depleted,
            deleted,
        } = filter;

        if let Some(id) = id {
            query = query
                .filter(mapper::id.eq_any(id.into_iter().map(|mapper| mapper.into_untyped_uuid())));
        }

        if let Some(name) = name {
            query = query.filter(mapper::name.eq_any(name));
        }

        if !depleted {
            query = query.filter(mapper::depleted_at.is_null());
        }

        if !deleted {
            query = query.filter(mapper::deleted_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(mapper::created_at.desc())
            .get_results_async::<MapperModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }

    #[instrument(name = "MapperStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, new_mapper: &NewMapper) -> Result<Mapper, StoreError> {
        tracing::trace!("Upserting mapper");

        let depleted = new_mapper
            .max_activations
            .map(|max| new_mapper.activations.unwrap_or(0) == max)
            .unwrap_or(false);

        // On insert (a brand new mapper) the provided activation count is stored
        // as-is. On conflict (an existing mapper redeeming an activation) the
        // count is incremented atomically relative to the *current* row value,
        // guarded so it can never exceed `max_activations`. Computing the new
        // value from the committed row (rather than a caller-supplied absolute
        // value derived from a stale snapshot) closes the read-modify-write race
        // where two concurrent logins could both redeem a single-use mapper.
        //
        // `INSERT ... ON CONFLICT DO UPDATE` takes a row lock, so concurrent
        // redemptions serialize: the second observes the incremented value and
        // the `WHERE` guard prevents it from applying. When the guard rejects the
        // update the statement returns no rows, surfacing as a not-found error
        // that the caller treats as a depleted mapper.
        let mapper_m: MapperModel = diesel::sql_query(
            r#"
            WITH upserted AS (
                INSERT INTO mapper (id, name, rule, activations, max_activations, depleted_at)
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (id) DO UPDATE
                SET
                    activations = COALESCE(mapper.activations, 0) + 1,
                    depleted_at = CASE
                        WHEN mapper.max_activations IS NOT NULL
                             AND COALESCE(mapper.activations, 0) + 1 >= mapper.max_activations
                        THEN now()
                        ELSE NULL
                    END
                WHERE mapper.max_activations IS NULL
                   OR COALESCE(mapper.activations, 0) < mapper.max_activations
                RETURNING *
            )
            SELECT * FROM upserted
            "#,
        )
        .bind::<diesel::sql_types::Uuid, _>(new_mapper.id.into_untyped_uuid())
        .bind::<diesel::sql_types::Text, _>(new_mapper.name.clone())
        .bind::<diesel::sql_types::Jsonb, _>(new_mapper.rule.clone())
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Integer>, _>(new_mapper.activations)
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Integer>, _>(
            new_mapper.max_activations,
        )
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>, _>(if depleted {
            Some(Utc::now())
        } else {
            None
        })
        .get_result_async(&*self.pool.get().await?)
        .await?;

        Ok(mapper_m.into())
    }

    #[instrument(name = "MapperStore::delete", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn delete(&self, id: &TypedUuid<MapperId>) -> Result<Option<Mapper>, StoreError> {
        tracing::trace!("Deleting mapper");

        let _ = update(mapper::dsl::mapper)
            .filter(mapper::id.eq(id.into_untyped_uuid()))
            .set(mapper::deleted_at.eq(Utc::now()))
            .execute_async(&*self.pool.get().await?)
            .await?;

        MapperStore::get(self, id, false, true).await
    }
}

#[async_trait]
impl MapperEventStore for PostgresStore {
    #[instrument(name = "MapperEventStore::record", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn record(&self, event: &NewMapperEvent) -> Result<MapperEvent, StoreError> {
        tracing::trace!("Recording mapper event");

        let model: MapperEventModel = insert_into(mapper_event::dsl::mapper_event)
            .values((
                mapper_event::id.eq(event.id.into_untyped_uuid()),
                mapper_event::mapper_id.eq(event.mapper_id.into_untyped_uuid()),
                mapper_event::mapper_name.eq(event.mapper_name.clone()),
                mapper_event::user_id.eq(event.user_id.into_untyped_uuid()),
                mapper_event::rule.eq(event.rule.clone()),
                mapper_event::source.eq(event.source),
            ))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(model.into())
    }

    #[instrument(name = "MapperEventStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: MapperEventFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<MapperEvent>, StoreError> {
        tracing::trace!("Listing mapper events");

        let mut query = mapper_event::dsl::mapper_event.into_boxed();

        let MapperEventFilter {
            id,
            mapper_id,
            source,
        } = filter;

        if let Some(id) = id {
            query = query
                .filter(mapper_event::id.eq_any(id.into_iter().map(|id| id.into_untyped_uuid())));
        }

        if let Some(mapper_id) = mapper_id {
            query = query.filter(
                mapper_event::mapper_id
                    .eq_any(mapper_id.into_iter().map(|id| id.into_untyped_uuid())),
            );
        }

        if let Some(source) = source {
            query = query.filter(mapper_event::source.eq(source));
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(mapper_event::created_at.desc())
            .get_results_async::<MapperEventModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }
}

#[async_trait]
impl LinkRequestStore for PostgresStore {
    #[instrument(name = "LinkRequestStore::get", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn get(
        &self,
        id: &TypedUuid<LinkRequestId>,
        expired: bool,
        completed: bool,
    ) -> Result<Option<LinkRequest>, StoreError> {
        tracing::trace!("Get link request");

        let client = LinkRequestStore::list(
            self,
            LinkRequestFilter {
                id: Some(vec![*id]),
                provider_id: None,
                user_id: None,
                expired,
                completed,
            },
            &ListPagination::default().limit(1),
        )
        .await?;

        Ok(client.into_iter().nth(0))
    }

    #[instrument(name = "LinkRequestStore::list", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn list(
        &self,
        filter: LinkRequestFilter,
        pagination: &ListPagination,
    ) -> Result<Vec<LinkRequest>, StoreError> {
        tracing::trace!("Listing link requests");

        let mut query = link_request::dsl::link_request.into_boxed();

        let LinkRequestFilter {
            id,
            provider_id,
            user_id,
            expired,
            completed,
        } = filter;

        if let Some(id) = id {
            query = query.filter(
                link_request::id.eq_any(id.into_iter().map(|link| link.into_untyped_uuid())),
            );
        }

        if let Some(provider_id) = provider_id {
            query = query.filter(
                link_request::source_provider_id.eq_any(
                    provider_id
                        .into_iter()
                        .map(|provider| provider.into_untyped_uuid()),
                ),
            );
        }

        if let Some(user_id) = user_id {
            query = query.filter(link_request::target_api_user_id.eq_any(user_id));
        }

        if !expired {
            query = query.filter(link_request::expires_at.gt(Utc::now()));
        }

        if !completed {
            query = query.filter(link_request::completed_at.is_null());
        }

        let results = query
            .offset(pagination.offset)
            .limit(pagination.limit)
            .order(link_request::created_at.desc())
            .get_results_async::<LinkRequestModel>(&*self.pool.get().await?)
            .await?;

        Ok(results.into_iter().map(|model| model.into()).collect())
    }

    #[instrument(name = "LinkRequestStore::upsert", skip_all, fields(otel.kind = "client", db.system.name = "postgresql"), err(Debug))]
    async fn upsert(&self, request: &NewLinkRequest) -> Result<LinkRequest, StoreError> {
        tracing::trace!("Upserting link request");

        let link_request_m: LinkRequestModel = insert_into(link_request::dsl::link_request)
            .values((
                link_request::id.eq(request.id.into_untyped_uuid()),
                link_request::source_provider_id.eq(request.source_provider_id.into_untyped_uuid()),
                link_request::source_api_user_id.eq(request.source_user_id.into_untyped_uuid()),
                link_request::target_api_user_id.eq(request.target_user_id.into_untyped_uuid()),
                link_request::secret_signature.eq(request.secret_signature.clone()),
                link_request::created_at.eq(Utc::now()),
                link_request::expires_at.eq(request.expires_at),
                link_request::completed_at.eq(request.completed_at),
            ))
            .on_conflict(link_request::id)
            .do_update()
            .set((link_request::completed_at.eq(excluded(link_request::completed_at)),))
            .get_result_async(&*self.pool.get().await?)
            .await?;

        Ok(link_request_m.into())
    }
}
