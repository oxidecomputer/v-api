// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use auth::AuthContext;
use chrono::{TimeDelta, Utc};
use dropshot::{ClientErrorStatusCode, HttpError, RequestContext, ServerContext};
use jsonwebtoken::jwk::JwkSet;
use newtype_uuid::{GenericUuid, TypedUuid};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "sagas")]
use slog::Logger;
use std::{collections::BTreeSet, fmt::Debug, future::Future, path::PathBuf, sync::Arc};
use thiserror::Error;
use tracing::instrument;
use user::{RegisteredAccessToken, UnboundedCredential, UserContextError};
use uuid::Uuid;
#[cfg(feature = "sagas")]
use v_model::saga::{
    storage::{SagaEventStore, SagaStore},
    view::SagaExecNodeId,
};
use v_model::{
    AccessGroup, AccessGroupId, AccessGroupSource, ApiUserInfo, ApiUserProvider, LinkRequest,
    Mapper, MapperId, MapperSource, NewApiUserProvider, NewLinkRequest, OAuthClientId, Permissions,
    UserId, UserProviderId,
    permissions::{Caller, Permission},
    schema_ext::MapperKind,
    storage::{
        AccessGroupFilter, AccessGroupStore, AccessTokenStore, ApiKeyStore,
        ApiUserContactEmailStore, ApiUserFilter, ApiUserProviderFilter, ApiUserProviderStore,
        ApiUserStore, LinkRequestStore, ListPagination, LoginAttemptStore, MagicLinkAttemptStore,
        MagicLinkRedirectUriStore, MagicLinkSecretStore, MagicLinkStore, MapperEventStore,
        MapperStore, OAuthClientAssertionStore, OAuthClientKeyStore, OAuthClientRedirectUriStore,
        OAuthClientSecretStore, OAuthClientStore, ServiceAccountStore, ServiceAccountTokenStore,
        StoreError,
        postgres::{PostgresError, PostgresStore},
    },
};

use crate::{
    authn::{
        AuthError, AuthToken, Sign, SigningKeyError, VerificationResult, Verify,
        client_assertion::AssertionPolicy,
        jwt::{
            DEFAULT_JWT_EXPIRATION, JwtSigner, JwtSignerError, ServiceAccountClaims, UserClaims,
        },
    },
    config::{ClientCredentialsConfig, JwtConfig, ResolvedAsymmetricKey},
    endpoints::login::{
        ExternalUserId, UserInfo,
        oauth::{
            ClientType, OAuthProvider, OAuthProviderError, OAuthProviderFn, OAuthProviderName,
        },
    },
    error::ApiError,
    mapper::DefaultMappingEngine,
    permissions::{VAppPermission, VPermission},
    response::{ResourceErrorInner, unauthorized},
    util::response::{
        ResourceError, ResourceResult, client_error, internal_error, resource_error,
        resource_restricted,
    },
};

/// How long an invite to a group can be accepted
const DEFAULT_INVITE_TTL: TimeDelta = TimeDelta::days(30);

pub mod auth;
pub mod group;
pub use group::{GroupContext, GroupInvite, GroupMembershipGrant};
pub mod link;
pub use link::LinkContext;
pub mod login;
pub use login::LoginContext;
pub mod magic_link;
pub use magic_link::{MagicLinkContext, MagicLinkMessage, MagicLinkTarget};
pub mod mapping;
use mapping::AddMapperError;
pub use mapping::MappingContext;
pub mod oauth;
pub use oauth::{
    ClientAuthenticationError, OAuthContext, OAuthError, RegisteredServiceAccountToken,
    ServiceAccountCallerError,
};
#[cfg(feature = "sagas")]
pub mod saga;
#[cfg(feature = "sagas")]
pub use saga::SagaContext;
pub mod user;
pub use user::{BasePermissions, CallerExtension, ExtensionError, UserContext};

#[cfg(feature = "sagas")]
pub trait VApiStorage<P: Send + Sync>:
    ApiUserStore<P>
    + ApiKeyStore<P>
    + ApiUserContactEmailStore
    + ApiUserProviderStore
    + AccessTokenStore
    + LoginAttemptStore
    + OAuthClientStore
    + OAuthClientSecretStore
    + OAuthClientRedirectUriStore
    + OAuthClientKeyStore
    + OAuthClientAssertionStore
    + ServiceAccountStore<P>
    + ServiceAccountTokenStore
    + AccessGroupStore<P>
    + MapperStore
    + MapperEventStore
    + LinkRequestStore
    + MagicLinkStore
    + MagicLinkSecretStore
    + MagicLinkRedirectUriStore
    + MagicLinkAttemptStore
    + SagaStore
    + SagaEventStore
    + Send
    + Sync
    + 'static
{
}
#[cfg(feature = "sagas")]
impl<P, T> VApiStorage<P> for T
where
    P: Permission,
    T: ApiUserStore<P>
        + ApiKeyStore<P>
        + ApiUserContactEmailStore
        + ApiUserProviderStore
        + AccessTokenStore
        + LoginAttemptStore
        + OAuthClientStore
        + OAuthClientSecretStore
        + OAuthClientRedirectUriStore
        + OAuthClientKeyStore
        + OAuthClientAssertionStore
        + ServiceAccountStore<P>
        + ServiceAccountTokenStore
        + AccessGroupStore<P>
        + MapperStore
        + MapperEventStore
        + LinkRequestStore
        + MagicLinkStore
        + MagicLinkSecretStore
        + MagicLinkRedirectUriStore
        + MagicLinkAttemptStore
        + SagaStore
        + SagaEventStore
        + Send
        + Sync
        + 'static,
{
}

#[cfg(not(feature = "sagas"))]
pub trait VApiStorage<P: Send + Sync>:
    ApiUserStore<P>
    + ApiKeyStore<P>
    + ApiUserContactEmailStore
    + ApiUserProviderStore
    + AccessTokenStore
    + LoginAttemptStore
    + OAuthClientStore
    + OAuthClientSecretStore
    + OAuthClientRedirectUriStore
    + OAuthClientKeyStore
    + OAuthClientAssertionStore
    + ServiceAccountStore<P>
    + ServiceAccountTokenStore
    + AccessGroupStore<P>
    + MapperStore
    + MapperEventStore
    + LinkRequestStore
    + MagicLinkStore
    + MagicLinkSecretStore
    + MagicLinkRedirectUriStore
    + MagicLinkAttemptStore
    + Send
    + Sync
    + 'static
{
}
#[cfg(not(feature = "sagas"))]
impl<P, T> VApiStorage<P> for T
where
    P: Permission,
    T: ApiUserStore<P>
        + ApiKeyStore<P>
        + ApiUserContactEmailStore
        + ApiUserProviderStore
        + AccessTokenStore
        + LoginAttemptStore
        + OAuthClientStore
        + OAuthClientSecretStore
        + OAuthClientRedirectUriStore
        + OAuthClientKeyStore
        + OAuthClientAssertionStore
        + ServiceAccountStore<P>
        + ServiceAccountTokenStore
        + AccessGroupStore<P>
        + MapperStore
        + MapperEventStore
        + LinkRequestStore
        + MagicLinkStore
        + MagicLinkSecretStore
        + MagicLinkRedirectUriStore
        + MagicLinkAttemptStore
        + Send
        + Sync
        + 'static,
{
}

pub struct VContext<T> {
    public_url: String,
    client_credentials: ClientCredentialsConfig,
    storage: Arc<dyn VApiStorage<T>>,
    auth: AuthContext<T>,
    pub group: GroupContext<T>,
    pub link: LinkContext<T>,
    pub login: LoginContext<T>,
    pub magic_link: MagicLinkContext<T>,
    pub mapping: MappingContext<T>,
    pub oauth: OAuthContext<T>,
    pub user: UserContext<T>,
    #[cfg(feature = "sagas")]
    pub saga: SagaContext<T>,
}

impl<T> Debug for VContext<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VContext")
            .field("public_url", &self.public_url)
            .finish()
    }
}

pub trait ApiContext: ServerContext {
    type AppPermissions: VAppPermission;
    fn v_ctx(&self) -> &VContext<Self::AppPermissions>;
}

impl<T> ApiContext for VContext<T>
where
    T: VAppPermission,
{
    type AppPermissions = T;
    fn v_ctx(&self) -> &VContext<T> {
        self
    }
}

impl<T> ApiContext for RequestContext<T>
where
    T: ApiContext,
{
    type AppPermissions = T::AppPermissions;
    fn v_ctx(&self) -> &VContext<T::AppPermissions> {
        self.context().v_ctx()
    }
}

pub trait VContextWithCaller<T>
where
    T: Permission,
{
    fn as_ctx(
        &self,
    ) -> impl Future<Output = Result<(&VContext<T>, Caller<T>), VContextCallerError<T>>>;
}

#[derive(Debug, Error)]
pub enum VContextError {
    #[error("Failed to construct internal auth context")]
    InternalAuthContext,
}

#[derive(Debug, Error)]
pub enum VContextCallerError<T> {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Caller(#[from] UserContextError),
    #[error(transparent)]
    ServiceAccount(#[from] ServiceAccountCallerError),
    #[error("Request is unauthenticated")]
    Unauthenticated(Caller<T>),
}

impl<T> From<VContextCallerError<T>> for HttpError {
    fn from(value: VContextCallerError<T>) -> Self {
        match value {
            VContextCallerError::Auth(inner) => inner.into(),
            VContextCallerError::Caller(inner) => inner.into(),
            VContextCallerError::ServiceAccount(inner) => inner.into(),
            VContextCallerError::Unauthenticated(_) => unauthorized(),
        }
    }
}

impl From<ServiceAccountCallerError> for HttpError {
    fn from(error: ServiceAccountCallerError) -> Self {
        tracing::info!(?error, "Failed to authenticate service account");

        match error {
            ServiceAccountCallerError::FailedToAuthenticate
            | ServiceAccountCallerError::InvalidToken => client_error(
                ClientErrorStatusCode::UNAUTHORIZED,
                "Failed to authenticate",
            ),
            ServiceAccountCallerError::Scope(_) => {
                client_error(ClientErrorStatusCode::BAD_REQUEST, "Invalid scope")
            }
            ServiceAccountCallerError::Storage(_) => internal_error("Internal storage failed"),
        }
    }
}

impl<T, U> VContextWithCaller<T> for RequestContext<U>
where
    T: VAppPermission,
    U: ApiContext<AppPermissions = T>,
{
    async fn as_ctx(&self) -> Result<(&VContext<T>, Caller<T>), VContextCallerError<T>> {
        let ctx = self.v_ctx();
        let caller = ctx.get_caller(self).await?;
        Ok((ctx, caller))
    }
}

impl From<UserContextError> for HttpError {
    fn from(error: UserContextError) -> Self {
        tracing::info!(?error, "Failed to authenticate caller");

        match error {
            UserContextError::BoundaryRequired => client_error(
                ClientErrorStatusCode::BAD_REQUEST,
                "permission boundary must be defined for a cross-user token",
            ),
            UserContextError::FailedToAuthenticate => client_error(
                ClientErrorStatusCode::UNAUTHORIZED,
                "Failed to authenticate",
            ),
            UserContextError::InvalidKey => client_error(
                ClientErrorStatusCode::UNAUTHORIZED,
                "Failed to authenticate",
            ),
            UserContextError::InvalidToken => client_error(
                ClientErrorStatusCode::UNAUTHORIZED,
                "Failed to authenticate",
            ),
            UserContextError::Jwt(_) => internal_error("Credential signing failed"),
            UserContextError::Scope(_) => {
                client_error(ClientErrorStatusCode::UNAUTHORIZED, "Invalid scope")
            }
            UserContextError::Storage(_) => internal_error("Internal storage failed"),
        }
    }
}

impl<T> VContext<T>
where
    T: VAppPermission,
{
    pub fn device_client(&self) -> ClientType {
        ClientType::Device
    }

    pub fn web_client(&self) -> ClientType {
        ClientType::Web
    }

    pub fn set_storage(&mut self, storage: Arc<dyn VApiStorage<T>>) {
        self.storage = storage;
        self.group.set_storage(self.storage.clone());
        self.link.set_storage(self.storage.clone());
        self.login.set_storage(self.storage.clone());
        self.mapping.set_storage(self.storage.clone());
        self.oauth.set_storage(self.storage.clone());
        self.user.set_storage(self.storage.clone());
    }

    pub async fn jwks(&self) -> &JwkSet {
        self.auth.jwks().await
    }

    pub fn issuer(&self) -> String {
        self.public_url().to_string()
    }

    pub async fn service_token(&self, audience: &str) -> Result<String, JwtSignerError> {
        #[derive(Debug, Serialize)]
        struct ServiceClaims {
            iss: String,
            aud: String,
            sub: String,
            exp: i64,
            nbf: i64,
            jti: Uuid,
        }
        self.sign_jwt(&ServiceClaims {
            iss: self.issuer(),
            aud: audience.to_string(),
            sub: self.issuer(),
            exp: Utc::now().timestamp() + 3600,
            nbf: Utc::now().timestamp(),
            jti: Uuid::new_v4(),
        })
        .await
    }

    pub async fn sign_jwt<C>(&self, claims: &C) -> Result<String, JwtSignerError>
    where
        C: Serialize + Debug,
    {
        self.auth.sign_jwt(claims).await
    }

    pub fn signer(&self) -> &dyn Sign {
        self.auth.signer()
    }

    pub fn jwt_signer(&self) -> &JwtSigner {
        self.auth.jwt_signer()
    }

    #[cfg(test)]
    pub(crate) fn legacy_secret_signer(&self) -> &dyn Sign {
        self.auth.legacy_secret_signer()
    }

    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    pub fn with_public_url(&mut self, public_url: &str) -> &mut Self {
        self.public_url = public_url.to_string();
        self
    }

    fn builtin_unauthenticated_caller(&self) -> Caller<T> {
        self.auth.builtin_unauthenticated_caller()
    }

    pub fn add_unauthenticated_caller_permission(&mut self, permission: T) -> &mut Self {
        self.auth
            .builtin_unauthenticated_caller_mut()
            .permissions
            .insert(permission);
        self
    }

    pub fn remove_unauthenticated_caller_permission(&mut self, permission: &T) -> &mut Self {
        self.auth
            .builtin_unauthenticated_caller_mut()
            .permissions
            .remove(permission);
        self
    }

    pub fn builtin_registration_user(&self) -> Caller<T> {
        self.auth.builtin_registration_user()
    }

    pub fn add_registration_caller_permission(&mut self, permission: T) -> &mut Self {
        self.auth
            .builtin_registration_user_mut()
            .permissions
            .insert(permission);
        self
    }

    pub fn remove_registration_caller_permission(&mut self, permission: &T) -> &mut Self {
        self.auth
            .builtin_registration_user_mut()
            .permissions
            .remove(permission);

        self
    }

    pub fn client_assertion_policy(&self) -> AssertionPolicy {
        AssertionPolicy {
            audience: self.issuer(),
            now: Utc::now().timestamp(),
            max_lifetime: self.client_credentials.max_assertion_lifetime,
        }
    }

    pub async fn generate_service_account_token(
        &self,
        caller: &Caller<T>,
        client_id: &TypedUuid<OAuthClientId>,
        scope: Vec<String>,
    ) -> ResourceResult<RegisteredServiceAccountToken, OAuthError> {
        let expires_at =
            Utc::now() + TimeDelta::try_seconds(self.client_credentials.token_expiration).unwrap();
        let claims = ServiceAccountClaims::new(self, None, client_id, scope, expires_at);
        let token = self
            .oauth
            .register_service_account_token(caller, self.jwt_signer(), &claims)
            .await?;

        tracing::info!(?client_id, "Generated service account token");

        Ok(token)
    }

    pub fn generate_claims(
        &self,
        api_user: &TypedUuid<UserId>,
        api_user_provider: &TypedUuid<UserProviderId>,
        client_id: Uuid,
        scope: Vec<String>,
    ) -> UserClaims {
        let expires_at =
            Utc::now() + TimeDelta::try_seconds(self.auth.default_jwt_expiration()).unwrap();
        UserClaims::new(
            self,
            None,
            api_user,
            api_user_provider,
            client_id,
            scope,
            expires_at,
        )
    }

    pub fn insert_oauth_provider(
        &mut self,
        name: OAuthProviderName,
        provider_fn: Box<dyn OAuthProviderFn>,
    ) {
        if let Some(resolver) = provider_fn().identity_resolver() {
            self.mapping.set_identity_resolver(name.clone(), resolver);
        }
        self.auth.insert_oauth_provider(name, provider_fn);
    }

    pub async fn get_oauth_provider(
        &self,
        provider: &OAuthProviderName,
    ) -> Result<Box<dyn OAuthProvider + Send + Sync>, OAuthProviderError> {
        self.auth.get_oauth_provider(provider).await
    }

    pub async fn get_caller(
        &self,
        rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    ) -> Result<Caller<T>, VContextCallerError<T>> {
        self.get_caller_from_token(self.auth.authn_token(rqctx).await?.as_ref())
            .await
    }

    pub async fn get_caller_from_token(
        &self,
        auth: Option<&AuthToken>,
    ) -> Result<Caller<T>, VContextCallerError<T>> {
        match auth {
            Some(AuthToken::ServiceAccount(jwt)) => Ok(self
                .oauth
                .get_caller(&self.builtin_registration_user(), &jwt.claims)
                .await?),
            Some(AuthToken::User(token)) => Ok(self
                .user
                .get_caller(&self.builtin_registration_user(), &self.auth, token)
                .await?),
            None => {
                tracing::debug!("No token found in request");
                Err(VContextCallerError::Unauthenticated(
                    self.builtin_unauthenticated_caller(),
                ))
            }
        }
    }

    /// Ignoring case can match several providers that were registered before ids were compared
    /// ignoring case. The one whose id matches exactly is the one that has been logged in to.
    fn exact_provider_if_ambiguous(
        id: &str,
        providers: Vec<ApiUserProvider>,
    ) -> Vec<ApiUserProvider> {
        if providers.len() > 1 {
            let exact = providers
                .iter()
                .filter(|provider| provider.provider_id == id)
                .cloned()
                .collect::<Vec<_>>();
            if exact.len() == 1 {
                return exact;
            }
        }
        providers
    }

    #[instrument(skip(self, info), fields(info.external_id))]
    pub async fn register_api_user(
        &self,
        caller: &Caller<T>,
        info: UserInfo,
    ) -> ResourceResult<(ApiUserInfo<T>, ApiUserProvider), ApiError> {
        // Check if we have seen this identity before. Magic link ids are emails, so they match
        // ignoring case.
        let filter = ApiUserProviderFilter {
            provider: Some(vec![info.external_id.provider().to_string()]),
            provider_id: Some(vec![info.external_id.id().to_string()]),
            provider_id_ignore_case: matches!(info.external_id, ExternalUserId::MagicLink(_)),
            ..Default::default()
        };

        tracing::info!("Check for existing users matching the requested external id");

        let api_user_providers = Self::exact_provider_if_ambiguous(
            info.external_id.id(),
            self.user
                .list_api_user_provider(caller, filter, &ListPagination::unlimited())
                .await
                .inner_err_into()?,
        );

        // Determine the user_id upfront so we can pass it to
        // get_mapped_fields for event recording. For new users we
        // pre-generate the id; for existing users we use the known id.
        let (user_id, is_new_user) = match api_user_providers.len() {
            0 => (TypedUuid::new_v4(), true),
            1 => (api_user_providers[0].user_id, false),
            _ => {
                tracing::error!(
                    count = api_user_providers.len(),
                    "Found multiple providers for external id"
                );

                return resource_error(ApiError::from(StoreError::InvariantFailed(
                    "Multiple providers for external id found".to_string(),
                )));
            }
        };

        let visible_groups = self
            .group
            .list_groups(caller, AccessGroupFilter::default())
            .await
            .inner_err_into()?;
        let mapped_groups = self
            .mapping
            .get_mapped_fields(caller, &visible_groups, &info, user_id)
            .await
            .inner_err_into()?;

        tracing::debug!(?mapped_groups, "Computed mapped fields");

        if is_new_user {
            tracing::info!(
                ?mapped_groups,
                "Did not find any existing users. Registering a new user."
            );

            // Resolve the full groups so that create_api_user can verify
            // the caller is allowed to grant the permissions they carry.
            let groups = self
                .group
                .list_groups(
                    caller,
                    v_model::storage::AccessGroupFilter {
                        id: Some(mapped_groups.into_iter().collect()),
                        ..Default::default()
                    },
                )
                .await
                .inner_err_into()?;

            let user = self
                .user
                .create_api_user(caller, user_id, Permissions::default(), groups)
                .await
                .inner_err_into()?;

            let user_provider = self
                .user
                .update_api_user_provider(
                    caller,
                    NewApiUserProvider {
                        id: TypedUuid::new_v4(),
                        user_id: user.user.id,
                        emails: info.verified_emails,
                        provider: info.external_id.provider().to_string(),
                        provider_id: info.external_id.id().to_string(),
                        display_names: info.display_name.map(|name| vec![name]).unwrap_or_default(),
                    },
                )
                .await
                .inner_err_into()?;

            Ok((user, user_provider))
        } else {
            tracing::info!(
                "Found an existing user provider. Ensuring mapped permissions and groups for user."
            );

            // This branch ensures that there is a 0th indexed item
            let mut provider = api_user_providers.into_iter().nth(0).unwrap();

            // Update the provider with the newest user info
            provider.emails = info.verified_emails;
            provider.display_names = info.display_name.map(|name| vec![name]).unwrap_or_default();

            tracing::info!(?provider.id, "Updating provider for user");

            let provider = self
                .user
                .update_api_user_provider(caller, provider.clone().into())
                .await
                .inner_err_into()?;

            tracing::info!(?provider.id, ?provider.user_id, "Updating found user permissions and groups");

            // Add mapped groups to the existing user
            for group_id in &mapped_groups {
                self.add_api_user_to_group(caller, &provider.user_id, group_id)
                    .await
                    .inner_err_into()?;
            }

            let updated_user = self
                .user
                .get_api_user(caller, &provider.user_id)
                .await
                .inner_err_into()?;

            tracing::info!(?updated_user.user.id, "Updated user permissions and groups");

            Ok((updated_user, provider))
        }
    }

    /// Issues an access token to a user through the named client
    pub async fn generate_access_token(
        &self,
        caller: &Caller<T>,
        api_user: &TypedUuid<UserId>,
        api_user_provider: &TypedUuid<UserProviderId>,
        client_id: Uuid,
        scope: Vec<String>,
    ) -> Result<RegisteredAccessToken, ApiError> {
        let claims = self.generate_claims(api_user, api_user_provider, client_id, scope);
        let token = self
            .user
            .register_access_token(caller, self.jwt_signer(), api_user, &claims)
            .await?;

        tracing::info!(api_user_id = ?api_user, "Generated access token");

        Ok(token)
    }

    pub async fn list_api_users_for_group(
        &self,
        caller: &Caller<T>,
        group_id: TypedUuid<AccessGroupId>,
    ) -> ResourceResult<Vec<ApiUserInfo<T>>, StoreError> {
        if caller.can(&VPermission::GetGroup(group_id).into()) {
            Ok(self
                .user
                .list_api_user(
                    caller,
                    ApiUserFilter::default().groups(vec![group_id]),
                    &ListPagination::unlimited(),
                )
                .await?)
        } else {
            resource_restricted()
        }
    }

    pub async fn add_api_user_to_group(
        &self,
        caller: &Caller<T>,
        api_user_id: &TypedUuid<UserId>,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        let group = self.group.get_group(caller, group_id).await?;
        self.user
            .add_user_to_group(caller, api_user_id, &group)
            .await
    }

    /// Adds every user holding `email` to a group. If no user holds it yet, invites the first
    /// user to log in with it. Requires the same permissions as adding an existing user to the
    /// group. `email` is expected to be normalized by the caller.
    pub async fn grant_group_membership(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        email: &str,
    ) -> ResourceResult<GroupMembershipGrant, StoreError> {
        let group = self.group.get_group(caller, group_id).await?;
        if !UserContext::can_change_membership(caller, &group, "add") {
            return resource_restricted();
        }

        // Looked up without the caller's view of users. The caller learns only whether the email
        // belongs to a user, not which.
        let filter = ApiUserProviderFilter {
            email: Some(vec![email.to_string()]),
            ..Default::default()
        };
        let user_ids =
            ApiUserProviderStore::list(&*self.storage, filter, &ListPagination::unlimited())
                .await?
                .into_iter()
                .map(|provider| provider.user_id)
                .collect::<BTreeSet<_>>();

        let mut added = false;
        for user_id in &user_ids {
            match self
                .user
                .add_user_to_group_unread(caller, user_id, &group)
                .await
            {
                Ok(_) => added = true,
                // The provider of a deleted user may outlive it
                Err(ResourceError::DoesNotExist) => {
                    tracing::info!(?user_id, "Skipping deleted user with matching email");
                }
                Err(err) => return Err(err),
            }
        }

        if added {
            return Ok(GroupMembershipGrant::Added);
        }

        let existing = self
            .mapping
            .list_invites(group_id)
            .await?
            .into_iter()
            .find(|mapper| {
                mapper.rule.get("email").and_then(|email| email.as_str()) == Some(email)
            });
        let mapper = match existing {
            Some(mapper) => mapper,
            None => {
                let mapper = self
                    .mapping
                    .add_invite(caller, &group, email, Utc::now() + DEFAULT_INVITE_TTL)
                    .await
                    .map_err(|err| match err {
                        AddMapperError::InvalidRule => {
                            ResourceError::InternalError(StoreError::InvariantFailed(
                                "Mapping engine does not support email address rules".to_string(),
                            ))
                        }
                        AddMapperError::Resource(err) => err,
                        // Email address rules do not name an account that needs resolving
                        err @ (AddMapperError::UnsupportedProvider(_)
                        | AddMapperError::Identity(_)) => ResourceError::InternalError(
                            StoreError::InvariantFailed(err.to_string()),
                        ),
                    })?;
                tracing::info!(caller = ?caller.principal, ?group_id, invite_id = ?mapper.id, "Created group invite");
                mapper
            }
        };

        let created_by = self
            .mapping
            .creators(vec![mapper.id])
            .await?
            .remove(&mapper.id);
        GroupInvite::from_mapper(mapper, created_by)
            .map(|invite| GroupMembershipGrant::Invited { invite })
            .ok_or_else(|| {
                ResourceError::InternalError(StoreError::InvariantFailed(
                    "Stored invite is malformed".to_string(),
                ))
            })
    }

    /// The invites to a group that can still be accepted
    pub async fn list_group_invites(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> ResourceResult<Vec<GroupInvite>, StoreError> {
        let group = self.group.get_group(caller, group_id).await?;
        if !caller.can(&VPermission::ManageGroupMembership(group.id).into()) {
            return resource_restricted();
        }

        let invites = self.mapping.list_invites(group_id).await?;
        let mut creators = self
            .mapping
            .creators(invites.iter().map(|invite| invite.id).collect())
            .await?;

        Ok(invites
            .into_iter()
            .filter_map(|mapper| {
                let created_by = creators.remove(&mapper.id);
                GroupInvite::from_mapper(mapper, created_by)
            })
            .collect())
    }

    /// Revokes an invite to a group. Revoking never adds access, so it requires only the
    /// group's membership permission.
    pub async fn revoke_group_invite(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        invite_id: &TypedUuid<MapperId>,
    ) -> ResourceResult<GroupInvite, StoreError> {
        let group = self.group.get_group(caller, group_id).await?;
        if !caller.can(&VPermission::ManageGroupMembership(group.id).into()) {
            return resource_restricted();
        }

        let mapper = self
            .mapping
            .revoke_invite(caller, group_id, invite_id)
            .await?;
        let created_by = self
            .mapping
            .creators(vec![mapper.id])
            .await?
            .remove(&mapper.id);
        GroupInvite::from_mapper(mapper, created_by).ok_or_else(|| {
            ResourceError::InternalError(StoreError::InvariantFailed(
                "Stored invite is malformed".to_string(),
            ))
        })
    }

    pub async fn remove_api_user_from_group(
        &self,
        caller: &Caller<T>,
        api_user_id: &TypedUuid<UserId>,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        let group = self.group.get_group(caller, group_id).await?;
        self.user
            .remove_user_from_group(caller, api_user_id, &group)
            .await
    }

    pub async fn complete_link_request(
        &self,
        caller: &Caller<T>,
        link_request: LinkRequest,
    ) -> ResourceResult<ApiUserProvider, StoreError> {
        let mut provider = self
            .user
            .get_api_user_provider(
                caller,
                &link_request.source_user_id,
                &link_request.source_provider_id,
            )
            .await?;

        // Completing a link lets the source login identity sign in as the target user with full
        // access. Only the target user may complete it.
        if caller.is(&link_request.target_user_id)
            && caller.get::<UnboundedCredential>().is_some()
            && caller.can(&VPermission::ManageApiUser(link_request.source_user_id).into())
        {
            provider.user_id = link_request.target_user_id;

            tracing::info!(?provider, "Created provider update");

            let source_user_id = link_request.source_user_id;
            let mut update_request: NewLinkRequest = link_request.into();
            update_request.completed_at = Some(Utc::now());
            LinkRequestStore::upsert(&*self.storage, &update_request).await?;

            Ok(
                ApiUserProviderStore::transfer(&*self.storage, provider.into(), source_user_id)
                    .await?,
            )
        } else {
            resource_restricted()
        }
    }
}

pub trait UnauthenticatedCaller<T> {
    /// Call to allow an unauthenticated caller to be returned.
    fn allow_unauthenticated(self) -> Result<Caller<T>, VContextCallerError<T>>;
}

impl<T> UnauthenticatedCaller<T> for Result<Caller<T>, VContextCallerError<T>> {
    fn allow_unauthenticated(self) -> Result<Caller<T>, VContextCallerError<T>> {
        self.or_else(|err| match err {
            VContextCallerError::Unauthenticated(caller) => Ok(caller),
            err => Err(err),
        })
    }
}

#[async_trait]
impl<T> Verify for VContext<T>
where
    T: VAppPermission,
{
    fn verify(&self, message: &[u8], signature: &[u8]) -> VerificationResult {
        self.auth.verify(message, signature)
    }
}

/// Configuration for a preset mapper that is loaded from service configuration.
///
/// Preset mappers exist only in memory for the lifetime of the process. They cannot
/// be modified or deleted via the API. They do not support activation limits, they
/// fire unconditionally whenever their rule matches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetMapperConfig {
    /// Human-readable name for this mapper
    pub name: String,
    /// The mapping rule as a JSON value (same format as dynamic mapper rules)
    pub rule: Value,
}

/// Configuration for a preset access group that is loaded from service configuration.
///
/// Preset groups exist only in memory for the lifetime of the process. Their name and
/// permissions are fixed by configuration and can not be changed via the API, and they
/// can not be deleted. Membership is still managed at runtime and is persisted against
/// the user, exactly as it is for dynamic groups.
///
/// Because a preset group is not persisted, removing it from configuration removes the
/// permissions it granted. Memberships that were recorded against it remain stored on
/// the users, and resolve again if the group is later returned to configuration.
///
/// Names must be unique across both preset groups and stored groups. Context creation
/// fails if a preset group shares its name with another preset group or with a group that
/// is held in storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresetGroupConfig<T> {
    /// Human-readable name for this group. Mapper rules reference groups by name
    pub name: String,
    /// The permissions granted to members of this group
    pub permissions: Permissions<T>,
}

#[derive(Debug, Error)]
pub enum VContextBuilderError {
    #[error("Conflicting configuration, only one of {0} and {1} can be set")]
    ConfigConflict(String, String),
    #[error("Preset group {0} conflicts with a stored group that has the same name")]
    ConflictingGroupName(String),
    #[error("Duplicate preset group name {0}")]
    DuplicateGroupName(String),
    #[error("Preset group {group} has an unsupported permission {permission}")]
    UnsupportedGroupPermission { group: String, permission: String },
    #[error("Duplicate mapper rule")]
    DuplicateMapperRule(String),
    #[error("Invalid mapper rule")]
    InvalidMapperRule(String),
    #[error("Failed to resolve key {kid}: {source}")]
    KeyResolution {
        kid: String,
        #[source]
        source: SigningKeyError,
    },
    #[error("{0} must be set to build a VContext")]
    MissingRequiredConfiguration(String),
    #[error("Failed to read from storage")]
    Store(#[from] StoreError),
    #[error("Failed to connect to storage")]
    Storage(#[from] PostgresError),
    #[error("Failed to build VContext")]
    VContext(#[from] VContextError),
}

pub struct VContextBuilder<T> {
    param_path: Option<PathBuf>,
    service_name: Option<String>,
    jwt_expiration: Option<i64>,
    client_credentials: Option<ClientCredentialsConfig>,
    public_url: Option<String>,
    storage: Option<Arc<dyn VApiStorage<T>>>,
    storage_url: Option<String>,
    keys: Option<Vec<ResolvedAsymmetricKey>>,
    mappers: Vec<PresetMapperConfig>,
    groups: Vec<PresetGroupConfig<T>>,
    #[cfg(feature = "sagas")]
    saga: Option<(TypedUuid<SagaExecNodeId>, Option<Logger>)>,
    additional_builtin_permissions: Vec<T>,
}

impl<T> Default for VContextBuilder<T>
where
    T: VAppPermission,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<T> VContextBuilder<T>
where
    T: VAppPermission,
{
    pub fn new() -> Self {
        Self {
            param_path: None,
            service_name: None,
            jwt_expiration: None,
            client_credentials: None,
            public_url: None,
            storage: None,
            storage_url: None,
            keys: None,
            mappers: Vec::new(),
            groups: Vec::new(),
            #[cfg(feature = "sagas")]
            saga: None,
            additional_builtin_permissions: Vec::new(),
        }
    }

    pub fn with_param_path(mut self, path: PathBuf) -> Self {
        self.param_path = Some(path);
        self
    }

    pub fn with_service_name(mut self, name: String) -> Self {
        self.service_name = Some(name);
        self
    }

    pub fn with_jwt_expiration(mut self, expiration: i64) -> Self {
        self.jwt_expiration = Some(expiration);
        self
    }

    pub fn with_client_credentials(mut self, config: ClientCredentialsConfig) -> Self {
        self.client_credentials = Some(config);
        self
    }

    pub fn with_public_url(mut self, url: String) -> Self {
        self.public_url = Some(url);
        self
    }

    pub fn with_storage(mut self, storage: Arc<dyn VApiStorage<T>>) -> Self {
        self.storage = Some(storage);
        self
    }

    pub fn with_storage_url(mut self, url: String) -> Self {
        self.storage_url = Some(url);
        self
    }

    pub fn with_keys(mut self, keys: Vec<ResolvedAsymmetricKey>) -> Self {
        self.keys = Some(keys);
        self
    }

    pub fn with_mappers(mut self, mappers: Vec<PresetMapperConfig>) -> Self {
        self.mappers = mappers;
        self
    }

    pub fn with_groups(mut self, groups: Vec<PresetGroupConfig<T>>) -> Self {
        self.groups = groups;
        self
    }

    #[cfg(feature = "sagas")]
    pub fn with_saga_backend(
        mut self,
        node_id: TypedUuid<SagaExecNodeId>,
        logger: Option<Logger>,
    ) -> Self {
        self.saga = Some((node_id, logger));
        self
    }

    pub fn with_additional_builtin_permissions(mut self, permissions: Vec<T>) -> Self {
        self.additional_builtin_permissions = permissions;
        self
    }

    #[allow(clippy::result_large_err)]
    pub async fn build(self) -> Result<VContext<T>, VContextBuilderError> {
        if self.storage.is_some() && self.storage_url.is_some() {
            return Err(VContextBuilderError::ConfigConflict(
                "storage".to_string(),
                "storage_url".to_string(),
            ));
        }
        if self.storage.is_none() && self.storage_url.is_none() {
            return Err(VContextBuilderError::MissingRequiredConfiguration(
                "storage".to_string(),
            ));
        }

        let public_url =
            self.public_url
                .ok_or(VContextBuilderError::MissingRequiredConfiguration(
                    "public_url".to_string(),
                ))?;
        let param_path = self.param_path;

        let storage = if let Some(storage) = self.storage {
            storage
        } else {
            Arc::new(
                PostgresStore::new(
                    &self
                        .storage_url
                        .expect("Storage url was previously checked to exist"),
                )
                .await?,
            )
        };
        let jwt = JwtConfig {
            default_expiration: self.jwt_expiration.unwrap_or(DEFAULT_JWT_EXPIRATION),
        };
        let keys = self
            .keys
            .ok_or(VContextBuilderError::MissingRequiredConfiguration(
                "keys".to_string(),
            ))?;

        // `keys` is a list of key components, where each one is either a signer or a verifier.
        // A key is skipped for a list it does not support (a signer can not act as a verifier
        // and vice versa), but any other resolution failure aborts construction. Silently
        // dropping a key would leave the server running but unable to verify otherwise valid
        // secrets and tokens.
        let mut jwks = vec![];
        let mut signers = vec![];
        let mut verifiers = vec![];
        for key in &keys {
            match key.resolve_jwk(param_path.as_deref()) {
                Ok(jwk) => jwks.push(jwk),
                Err(SigningKeyError::KeyDoesNotSupportFunction) => (),
                Err(source) => {
                    return Err(VContextBuilderError::KeyResolution {
                        kid: key.kid().to_string(),
                        source,
                    });
                }
            }
            match key.resolve_signer(param_path.as_deref()) {
                Ok(signer) => signers.push(signer),
                Err(SigningKeyError::KeyDoesNotSupportFunction) => (),
                Err(source) => {
                    return Err(VContextBuilderError::KeyResolution {
                        kid: key.kid().to_string(),
                        source,
                    });
                }
            }
            match key.resolve_verifier(param_path.as_deref()).await {
                Ok(verifier) => verifiers.push(verifier),
                Err(SigningKeyError::KeyDoesNotSupportFunction) => (),
                Err(source) => {
                    return Err(VContextBuilderError::KeyResolution {
                        kid: key.kid().to_string(),
                        source,
                    });
                }
            }
        }
        if signers.is_empty() {
            return Err(VContextBuilderError::MissingRequiredConfiguration(
                "signing key".to_string(),
            ));
        }
        if verifiers.is_empty() {
            return Err(VContextBuilderError::MissingRequiredConfiguration(
                "verification key".to_string(),
            ));
        }
        tracing::info!(
            jwks = jwks.len(),
            signers = signers.len(),
            verifiers = verifiers.len(),
            "Resolved signing and verification keys"
        );
        let jwks = JwkSet { keys: jwks };
        let auth_ctx = AuthContext::new(
            jwt,
            jwks,
            signers,
            verifiers,
            self.additional_builtin_permissions,
        )
        .map_err(|err| {
            tracing::error!(?err, "Auth context construction failed");
            VContextError::InternalAuthContext
        })?;
        let mut group_ctx = GroupContext::new(storage.clone());
        let mut user_ctx = UserContext::new(storage.clone());

        // Preset groups rae given Uuidv5 ids as they need to be deterministic. The id is stored in
        // the database for tracking group memberships.
        let preset_groups: Vec<AccessGroup<T>> = self
            .groups
            .into_iter()
            .map(|config| {
                let id = Uuid::new_v5(&Uuid::NAMESPACE_URL, config.name.as_bytes());
                AccessGroup {
                    id: TypedUuid::from_untyped_uuid(id),
                    name: config.name,
                    permissions: config.permissions,
                    source: AccessGroupSource::Preset,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    deleted_at: None,
                    generation: 0,
                }
            })
            .collect();

        if !preset_groups.is_empty() {
            tracing::info!(
                count = preset_groups.len(),
                "Loaded preset groups from configuration"
            );

            // Two preset groups with the same name would resolve to the same id, and mapper
            // rules could not distinguish between them
            let (_, duplicates) = preset_groups.iter().map(|g| &g.name).fold(
                (BTreeSet::default(), BTreeSet::default()),
                |(mut names, mut duplicates), name| {
                    if names.contains(&name) {
                        duplicates.insert(name);
                    } else {
                        names.insert(name);
                    }
                    (names, duplicates)
                },
            );

            if !duplicates.is_empty() {
                return Err(VContextBuilderError::DuplicateGroupName(
                    duplicates.first().unwrap().to_string(),
                ));
            }

            // Configuration naming a permission that no longer exists is outdated
            for group in &preset_groups {
                if let Some(permission) = group.permissions.iter().find(|p| p.is_unsupported()) {
                    return Err(VContextBuilderError::UnsupportedGroupPermission {
                        group: group.name.clone(),
                        permission: serde_json::to_string(permission)
                            .unwrap_or_else(|_| format!("{permission:?}")),
                    });
                }
            }

            // Creating a dynamic group with the name of a preset group is rejected, but a
            // stored group may predate the preset configuration. Mapper rules resolve groups
            // by name and would match both, so the ambiguity is not allowed to exist. A
            // failure to read stored groups is also fatal, as the check can not be skipped.
            let stored = AccessGroupStore::list(
                &*storage,
                AccessGroupFilter {
                    name: Some(preset_groups.iter().map(|g| g.name.clone()).collect()),
                    ..Default::default()
                },
                &ListPagination::unlimited(),
            )
            .await
            .map_err(|err| {
                tracing::error!(
                    ?err,
                    "Failed to check stored groups for preset group name conflicts"
                );
                err
            })?;

            for group in &stored {
                tracing::error!(
                    group_name = ?group.name,
                    stored_group_id = ?group.id,
                    "A stored group shares its name with a preset group. Mappers that \
                     reference this name would resolve to both groups. Either rename the \
                     preset group, or delete the stored group."
                );
            }

            if let Some(group) = stored.first() {
                return Err(VContextBuilderError::ConflictingGroupName(
                    group.name.clone(),
                ));
            }

            group_ctx.set_preset_groups(preset_groups.clone());
            user_ctx.set_preset_groups(preset_groups);
        }

        let mut mapping_ctx = MappingContext::new(storage.clone());
        mapping_ctx.set_engine(Some(Arc::new(DefaultMappingEngine)));

        // Convert preset mapper configs into Mapper structs with deterministic IDs
        let preset_mappers: Vec<Mapper> = self
            .mappers
            .into_iter()
            .map(|config| {
                // Generate a deterministic UUID v5 from the mapper name so that
                // IDs are stable across process restarts
                let id = Uuid::new_v5(&Uuid::NAMESPACE_URL, config.name.as_bytes());
                Mapper {
                    id: TypedUuid::from_untyped_uuid(id),
                    name: config.name,
                    rule: config.rule,
                    activations: None,
                    max_activations: None,
                    expires_at: None,
                    kind: MapperKind::Rule,
                    group_id: None,
                    source: MapperSource::Preset,
                    depleted_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    deleted_at: None,
                }
            })
            .collect();

        if !preset_mappers.is_empty() {
            tracing::info!(
                count = preset_mappers.len(),
                "Loaded preset mappers from configuration"
            );

            // Validate all preset mappers before setting them.
            for mapper in &preset_mappers {
                if !mapping_ctx.validate(&mapper.rule) {
                    return Err(VContextBuilderError::InvalidMapperRule(
                        mapper.name.to_string(),
                    ));
                }
            }

            // Ensure that we do not have any duplicate preset mappers
            let (_, duplicates) = preset_mappers.iter().map(|m| &m.name).fold(
                (BTreeSet::default(), BTreeSet::default()),
                |(mut names, mut duplicates), name| {
                    if names.contains(&name) {
                        duplicates.insert(name);
                    } else {
                        names.insert(name);
                    }
                    (names, duplicates)
                },
            );

            if !duplicates.is_empty() {
                return Err(VContextBuilderError::DuplicateMapperRule(
                    duplicates.first().unwrap().to_string(),
                ));
            }

            mapping_ctx.set_preset_mappers(preset_mappers);
        }

        #[cfg(feature = "sagas")]
        let saga = if let Some((node_id, logger)) = self.saga {
            SagaContext::new(node_id, storage.clone(), logger)
        } else {
            return Err(VContextBuilderError::MissingRequiredConfiguration(
                "saga".to_string(),
            ));
        };

        Ok(VContext {
            public_url,
            client_credentials: self.client_credentials.unwrap_or_default(),
            storage: storage.clone(),
            auth: auth_ctx,
            group: group_ctx,
            link: LinkContext::new(storage.clone()),
            login: LoginContext::new(storage.clone()),
            magic_link: MagicLinkContext::new(storage.clone()),
            mapping: mapping_ctx,
            oauth: OAuthContext::new(storage.clone()),
            user: user_ctx,
            #[cfg(feature = "sagas")]
            saga,
        })
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use mockall::predicate::eq;
    use newtype_uuid::{GenericUuid, TypedUuid};
    use std::{collections::BTreeSet, ops::Add, sync::Arc};
    use uuid::Uuid;
    use v_model::{
        AccessGroup, AccessGroupId, AccessGroupSource, AccessToken, AccessTokenId, ApiUser,
        ApiUserInfo, ApiUserProvider, LinkRequest, OAuthClient, OAuthClientId, ServiceAccount,
        ServiceAccountToken, ServiceAccountTokenId, UserId,
        permissions::{Caller, Permissions, Principal},
        storage::{
            AccessGroupFilter, ListPagination, MockAccessGroupStore, MockAccessTokenStore,
            MockApiUserProviderStore, MockApiUserStore, MockLinkRequestStore, MockOAuthClientStore,
            MockServiceAccountStore, MockServiceAccountTokenStore, StoreError,
        },
    };

    use crate::{
        VContextBuilder, VContextBuilderError,
        authn::{
            AuthToken, UserToken,
            jwt::{Jwt, ServiceAccountClaims, TokenClaims, UserClaims},
        },
        context::{
            ServiceAccountCallerError,
            user::{UnboundedCredential, UserContextError},
        },
        permissions::VPermission,
        util::tests::{MockKey, mock_key},
    };

    use dropshot::HttpError;

    use super::{
        PresetGroupConfig, UnauthenticatedCaller, VContext, VContextCallerError,
        test_mocks::{MockStorage, build_ctx_with_groups, mock_context, mock_context_with_groups},
    };

    async fn create_token(
        ctx: &VContext<VPermission>,
        token_id: TypedUuid<AccessTokenId>,
        user_id: TypedUuid<UserId>,
        scope: Vec<String>,
    ) -> AuthToken {
        let user: ApiUser<VPermission> = ApiUser {
            id: user_id,
            permissions: Permissions::new(),
            groups: BTreeSet::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        };

        let provider = ApiUserProvider {
            id: TypedUuid::new_v4(),
            user_id,
            provider: "test".to_string(),
            provider_id: "test_id".to_string(),
            emails: vec![],
            display_names: vec![],
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        };

        let user_token = ctx
            .sign_jwt(&UserClaims::new(
                ctx,
                Some(token_id),
                &user.id,
                &provider.id,
                Uuid::new_v4(),
                scope,
                Utc::now().add(TimeDelta::try_seconds(300).unwrap()),
            ))
            .await
            .unwrap();

        AuthToken::User(UserToken::Session(
            Jwt::new(ctx, &user_token).await.unwrap(),
        ))
    }

    #[tokio::test]
    async fn test_jwt_permissions() {
        let mut storage = MockStorage::new();

        // Initialize a test environment with a user belonging to a group
        let group_id = TypedUuid::new_v4();
        let group_permissions: Permissions<VPermission> = vec![VPermission::CreateGroup].into();
        let group = AccessGroup {
            id: group_id,
            name: "TestGroup".to_string(),
            permissions: group_permissions.clone(),
            source: AccessGroupSource::Dynamic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        };
        let pagination = ListPagination::unlimited();
        let mut group_store = MockAccessGroupStore::new();
        group_store
            .expect_list()
            .with(
                eq(AccessGroupFilter {
                    id: Some(vec![group_id]),
                    ..Default::default()
                }),
                eq(pagination),
            )
            .returning(move |_, _| Ok(vec![group.clone()]));

        let user_id = TypedUuid::new_v4();
        let user_permissions: Permissions<VPermission> = vec![VPermission::GetMappersAll].into();
        let mut groups = BTreeSet::new();
        groups.insert(group_id);
        let user = ApiUserInfo {
            user: ApiUser {
                id: user_id,
                permissions: user_permissions.clone(),
                groups,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            },
            email: None,
            providers: vec![],
        };

        let mut user_store = MockApiUserStore::new();
        user_store
            .expect_get()
            .with(eq(user.user.id), eq(false))
            .returning(move |_, _| Ok(Some(user.clone())));

        let mut token_store = MockAccessTokenStore::new();
        let valid_token_id = TypedUuid::new_v4();
        token_store
            .expect_get()
            .with(eq(valid_token_id), eq(false))
            .returning(move |_, _| {
                Ok(Some(AccessToken {
                    id: valid_token_id,
                    user_id,
                    revoked_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                }))
            });
        let invalid_token_id = TypedUuid::new_v4();
        token_store
            .expect_get()
            .with(eq(invalid_token_id), eq(false))
            .returning(move |_, _| Ok(None));

        storage.access_group_store = Some(Arc::new(group_store));
        storage.api_user_store = Some(Arc::new(user_store));
        storage.access_token_store = Some(Arc::new(token_store));

        let ctx = mock_context(Arc::new(storage)).await;

        // Construct a new token for test for the user without any scopes
        let token_with_no_scope = create_token(&ctx, valid_token_id, user_id, vec![]).await;

        // Verify the token
        let permissions = ctx
            .get_caller_from_token(Some(&token_with_no_scope))
            .await
            .unwrap();

        // Ensure the verified token has no permissions
        assert_eq!(Permissions::<VPermission>::new(), permissions.permissions);

        // Construct a new token for test for the user with scopes
        let token_with_read_user_info = create_token(
            &ctx,
            valid_token_id,
            user_id,
            vec![
                "group:info:w".to_string(),
                "mapper:r".to_string(),
                "user:info:r".to_string(),
            ],
        )
        .await;

        // Verify the token
        let permissions = ctx
            .get_caller_from_token(Some(&token_with_read_user_info))
            .await
            .unwrap();

        // Ensure the verified token has permission matching the intersection of the scopes
        // and the users permissions. Notably the user does not have any user permissions
        // and therefore the user:info:r scope confers no permissions
        assert_eq!(
            Permissions::<VPermission>::from(vec![
                VPermission::CreateGroup,
                VPermission::GetMappersAll,
            ]),
            permissions.permissions
        );

        // Construct a new token for test for the user that has been revoked
        let missing_token = create_token(
            &ctx,
            invalid_token_id,
            user_id,
            vec![
                "group:info:w".to_string(),
                "mapper:r".to_string(),
                "user:info:r".to_string(),
            ],
        )
        .await;

        // Verify the token
        let verification = ctx.get_caller_from_token(Some(&missing_token)).await;

        // The token verification should have failed at this point
        assert!(verification.is_err());
        match verification.unwrap_err() {
            VContextCallerError::Caller(UserContextError::InvalidToken) => (),
            other => panic!(
                "Exected to receive UserContextError::InvalidToken error. Instead found {:?}",
                other
            ),
        }

        // A correctly signed token that pairs a known token id with a different user must not be
        // accepted as that user
        let other_user_token = create_token(
            &ctx,
            valid_token_id,
            TypedUuid::new_v4(),
            vec!["full".to_string()],
        )
        .await;
        let verification = ctx.get_caller_from_token(Some(&other_user_token)).await;
        assert!(matches!(
            verification,
            Err(VContextCallerError::Caller(UserContextError::InvalidToken))
        ));
    }

    /// Signs a token for a service account and reads it back the way a request would
    async fn sign_and_read(
        ctx: &VContext<VPermission>,
        claims: &ServiceAccountClaims,
    ) -> AuthToken {
        let token = ctx.sign_jwt(claims).await.unwrap();
        Jwt::<TokenClaims>::new(ctx, &token).await.unwrap().into()
    }

    async fn service_account_token(
        ctx: &VContext<VPermission>,
        token_id: TypedUuid<ServiceAccountTokenId>,
        client_id: TypedUuid<OAuthClientId>,
        scope: &[&str],
    ) -> AuthToken {
        sign_and_read(
            ctx,
            &ServiceAccountClaims::new(
                ctx,
                Some(token_id),
                &client_id,
                scope.iter().map(|scope| scope.to_string()).collect(),
                Utc::now().add(TimeDelta::try_seconds(300).unwrap()),
            ),
        )
        .await
    }

    /// Storage holding one live client and its service account. Tokens are known only when they
    /// are listed in `tokens`, as the token id and the client it was issued to.
    async fn service_account_ctx(
        client_id: TypedUuid<OAuthClientId>,
        permissions: Option<Permissions<VPermission>>,
        tokens: Vec<(TypedUuid<ServiceAccountTokenId>, TypedUuid<OAuthClientId>)>,
    ) -> VContext<VPermission> {
        let mut client_store = MockOAuthClientStore::new();
        client_store.expect_get().returning(move |id, deleted| {
            Ok((id == &client_id && !deleted).then(|| OAuthClient {
                id: *id,
                secrets: vec![],
                redirect_uris: vec![],
                keys: vec![],
                created_at: Utc::now(),
                deleted_at: None,
            }))
        });

        let mut account_store = MockServiceAccountStore::new();
        account_store.expect_get().returning(move |id| {
            Ok(permissions.clone().map(|permissions| ServiceAccount {
                id: *id,
                permissions,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                generation: 0,
            }))
        });

        let mut token_store = MockServiceAccountTokenStore::new();
        token_store.expect_get().returning(move |id, _| {
            Ok(tokens.iter().find(|(token_id, _)| token_id == id).map(
                |(token_id, oauth_client_id)| ServiceAccountToken {
                    id: *token_id,
                    oauth_client_id: *oauth_client_id,
                    expires_at: Utc::now() + TimeDelta::try_seconds(300).unwrap(),
                    revoked_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                },
            ))
        });

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        storage.service_account_store = Some(Arc::new(account_store));
        storage.service_account_token_store = Some(Arc::new(token_store));

        mock_context(Arc::new(storage)).await
    }

    fn assert_invalid_service_account_token(
        result: Result<Caller<VPermission>, VContextCallerError<VPermission>>,
    ) {
        assert!(
            matches!(
                result,
                Err(VContextCallerError::ServiceAccount(
                    ServiceAccountCallerError::InvalidToken
                ))
            ),
            "{result:?}"
        );
    }

    /// Each kind of token is read back as the kind of principal it was issued for
    #[tokio::test]
    async fn tokens_are_read_as_the_principal_they_were_issued_for() {
        let ctx = mock_context(Arc::new(MockStorage::new())).await;

        let service =
            service_account_token(&ctx, TypedUuid::new_v4(), TypedUuid::new_v4(), &[]).await;
        assert!(matches!(service, AuthToken::ServiceAccount(_)));

        let user_token = ctx
            .sign_jwt(&UserClaims::new(
                &ctx,
                None,
                &TypedUuid::new_v4(),
                &TypedUuid::new_v4(),
                Uuid::new_v4(),
                vec![],
                Utc::now().add(TimeDelta::try_seconds(300).unwrap()),
            ))
            .await
            .unwrap();
        let user: AuthToken = Jwt::<TokenClaims>::new(&ctx, &user_token)
            .await
            .unwrap()
            .into();
        assert!(matches!(user, AuthToken::User(UserToken::Session(_))));
    }

    /// A service account caller holds the permissions of its service account, and is never a user
    #[tokio::test]
    async fn a_service_account_token_resolves_to_the_service_account() {
        let client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let held: Permissions<VPermission> =
            vec![VPermission::CreateGroup, VPermission::GetMappersAll].into();
        let ctx =
            service_account_ctx(client_id, Some(held.clone()), vec![(token_id, client_id)]).await;

        let token = service_account_token(&ctx, token_id, client_id, &["full"]).await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();

        assert_eq!(Principal::ServiceAccount(client_id), caller.principal);
        assert_eq!(None, caller.user_id());
        assert_eq!(held, caller.permissions);
        assert!(caller.extensions.is_empty());
    }

    /// The scope of a token narrows what the service account holds and never adds to it
    #[tokio::test]
    async fn a_service_account_token_is_narrowed_by_its_scope() {
        let client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let held: Permissions<VPermission> =
            vec![VPermission::CreateGroup, VPermission::GetMappersAll].into();
        let ctx = service_account_ctx(client_id, Some(held), vec![(token_id, client_id)]).await;

        let token =
            service_account_token(&ctx, token_id, client_id, &["group:info:w", "user:info:r"])
                .await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();

        assert_eq!(
            Permissions::<VPermission>::from(vec![VPermission::CreateGroup]),
            caller.permissions
        );

        let token = service_account_token(&ctx, token_id, client_id, &[]).await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();
        assert!(caller.permissions.is_empty());
    }

    /// A client that has never been granted anything resolves to a caller that holds nothing
    #[tokio::test]
    async fn a_service_account_without_permissions_holds_nothing() {
        let client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let ctx = service_account_ctx(client_id, None, vec![(token_id, client_id)]).await;

        let token = service_account_token(&ctx, token_id, client_id, &["full"]).await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();

        assert_eq!(Principal::ServiceAccount(client_id), caller.principal);
        assert!(caller.permissions.is_empty());
    }

    /// Permissions over the holder's own user or joined groups mean nothing without a user record,
    /// while value sets still resolve to their values
    #[tokio::test]
    async fn user_relative_permissions_resolve_to_nothing_for_a_service_account() {
        let client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let group_id = TypedUuid::new_v4();
        let held: Permissions<VPermission> = vec![
            VPermission::GetApiUserSelf,
            VPermission::GetGroupsJoined,
            VPermission::ManageGroups([group_id].into()),
        ]
        .into();
        let ctx = service_account_ctx(client_id, Some(held), vec![(token_id, client_id)]).await;

        let token = service_account_token(&ctx, token_id, client_id, &["full"]).await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();

        assert_eq!(
            Permissions::<VPermission>::from(vec![VPermission::ManageGroup(group_id)]),
            caller.permissions
        );
    }

    /// A token that is unknown or revoked, or that was issued to a different client, is refused
    #[tokio::test]
    async fn a_service_account_token_must_be_known_and_issued_to_the_client() {
        let client_id = TypedUuid::new_v4();
        let other_client_id = TypedUuid::new_v4();
        let foreign_token_id = TypedUuid::new_v4();
        let ctx = service_account_ctx(
            client_id,
            Some(vec![VPermission::CreateGroup].into()),
            vec![(foreign_token_id, other_client_id)],
        )
        .await;

        let unknown = service_account_token(&ctx, TypedUuid::new_v4(), client_id, &["full"]).await;
        assert_invalid_service_account_token(ctx.get_caller_from_token(Some(&unknown)).await);

        let foreign = service_account_token(&ctx, foreign_token_id, client_id, &["full"]).await;
        assert_invalid_service_account_token(ctx.get_caller_from_token(Some(&foreign)).await);
    }

    /// A token whose subject and client id name different clients is refused
    #[tokio::test]
    async fn a_service_account_token_must_name_one_client() {
        let client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let ctx = service_account_ctx(
            client_id,
            Some(vec![VPermission::CreateGroup].into()),
            vec![(token_id, client_id)],
        )
        .await;

        let mut claims = ServiceAccountClaims::new(
            &ctx,
            Some(token_id),
            &client_id,
            vec!["full".to_string()],
            Utc::now().add(TimeDelta::try_seconds(300).unwrap()),
        );
        claims.sub = TypedUuid::new_v4();
        let token = sign_and_read(&ctx, &claims).await;

        assert_invalid_service_account_token(ctx.get_caller_from_token(Some(&token)).await);
    }

    /// A token for a client that is deleted or does not exist is refused
    #[tokio::test]
    async fn a_service_account_token_for_a_missing_client_is_refused() {
        let client_id = TypedUuid::new_v4();
        let missing_client_id = TypedUuid::new_v4();
        let token_id = TypedUuid::new_v4();
        let ctx = service_account_ctx(
            client_id,
            Some(vec![VPermission::CreateGroup].into()),
            vec![(token_id, missing_client_id)],
        )
        .await;

        let token = service_account_token(&ctx, token_id, missing_client_id, &["full"]).await;
        let result = ctx.get_caller_from_token(Some(&token)).await;

        assert!(
            matches!(
                result,
                Err(VContextCallerError::ServiceAccount(
                    ServiceAccountCallerError::FailedToAuthenticate
                ))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn test_missing_token_is_rejected_as_unauthenticated() {
        let ctx = mock_context(Arc::new(MockStorage::new())).await;

        let err = ctx.get_caller_from_token(None).await.unwrap_err();
        match &err {
            VContextCallerError::Unauthenticated(caller) => {
                assert_eq!(
                    ctx.builtin_unauthenticated_caller().principal,
                    caller.principal
                )
            }
            other => panic!(
                "Expected an unauthenticated error. Instead found {:?}",
                other
            ),
        }

        assert_eq!(401, HttpError::from(err).status_code.as_u16());
    }

    #[tokio::test]
    async fn test_allow_unauthenticated_opts_in_to_the_unauthenticated_caller() {
        let ctx = mock_context(Arc::new(MockStorage::new())).await;

        let caller = ctx
            .get_caller_from_token(None)
            .await
            .allow_unauthenticated()
            .unwrap();

        assert_eq!(
            ctx.builtin_unauthenticated_caller().principal,
            caller.principal
        );
        assert_eq!(
            ctx.builtin_unauthenticated_caller().permissions,
            caller.permissions
        );
    }

    /// Opting in to unauthenticated callers must not hide a token that failed to verify
    #[test]
    fn test_allow_unauthenticated_keeps_other_errors() {
        let result: Result<Caller<VPermission>, VContextCallerError<VPermission>> =
            Err(VContextCallerError::Caller(UserContextError::InvalidToken));

        match result.allow_unauthenticated() {
            Err(VContextCallerError::Caller(UserContextError::InvalidToken)) => (),
            other => panic!(
                "Expected the token error to be kept. Instead found {:?}",
                other
            ),
        }
    }

    #[tokio::test]
    async fn test_preset_group_membership_grants_permissions() {
        let mut storage = MockStorage::new();

        // The preset group is not in storage, and so the store returns nothing for it
        let mut group_store = MockAccessGroupStore::new();
        group_store.expect_list().returning(|_, _| Ok(vec![]));

        let group_id: TypedUuid<AccessGroupId> =
            TypedUuid::from_untyped_uuid(Uuid::new_v5(&Uuid::NAMESPACE_URL, b"admins"));

        let user_id = TypedUuid::new_v4();
        let user = ApiUserInfo {
            user: ApiUser {
                id: user_id,
                permissions: Permissions::new(),
                groups: BTreeSet::from([group_id]),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            },
            email: None,
            providers: vec![],
        };

        let mut user_store = MockApiUserStore::new();
        user_store
            .expect_get()
            .with(eq(user_id), eq(false))
            .returning(move |_, _| Ok(Some(user.clone())));

        let token_id = TypedUuid::new_v4();
        let mut token_store = MockAccessTokenStore::new();
        token_store
            .expect_get()
            .with(eq(token_id), eq(false))
            .returning(move |_, _| {
                Ok(Some(AccessToken {
                    id: token_id,
                    user_id,
                    revoked_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                }))
            });

        storage.access_group_store = Some(Arc::new(group_store));
        storage.api_user_store = Some(Arc::new(user_store));
        storage.access_token_store = Some(Arc::new(token_store));

        let ctx = mock_context_with_groups(
            Arc::new(storage),
            vec![PresetGroupConfig {
                name: "admins".to_string(),
                permissions: vec![VPermission::CreateGroup].into(),
            }],
        )
        .await;

        // The group is installed as a preset group with an id derived from its name
        let presets = ctx.group.preset_groups();
        assert_eq!(1, presets.len());
        assert_eq!(group_id, presets[0].id);
        assert_eq!(AccessGroupSource::Preset, presets[0].source);

        let token = create_token(&ctx, token_id, user_id, vec!["group:info:w".to_string()]).await;
        let caller = ctx.get_caller_from_token(Some(&token)).await.unwrap();

        assert_eq!(
            Permissions::<VPermission>::from(vec![VPermission::CreateGroup]),
            caller.permissions
        );
    }

    /// Membership of a preset group is managed at runtime and stored against the user, and
    /// so users can be added to and removed from a group that only exists in configuration.
    #[tokio::test]
    async fn test_preset_group_membership_can_be_changed() {
        let group_id: TypedUuid<AccessGroupId> =
            TypedUuid::from_untyped_uuid(Uuid::new_v5(&Uuid::NAMESPACE_URL, b"admins"));
        let user_id = TypedUuid::new_v4();

        // Build a context whose stored user holds the supplied group memberships. The preset
        // group itself is never in storage.
        let ctx_with_memberships = |groups: BTreeSet<TypedUuid<AccessGroupId>>| async move {
            let user = ApiUserInfo {
                user: ApiUser {
                    id: user_id,
                    permissions: Permissions::<VPermission>::new(),
                    groups,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    deleted_at: None,
                    generation: 0,
                },
                email: None,
                providers: vec![],
            };

            let mut user_store = MockApiUserStore::new();
            user_store
                .expect_get()
                .with(eq(user_id), eq(false))
                .returning(move |_, _| Ok(Some(user.clone())));
            user_store.expect_update().returning(|update, _| {
                Ok(Some(ApiUserInfo {
                    user: ApiUser {
                        id: update.id,
                        permissions: update.permissions,
                        groups: update.groups,
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                        deleted_at: None,
                        generation: 0,
                    },
                    email: None,
                    providers: vec![],
                }))
            });

            let mut group_store = MockAccessGroupStore::new();
            group_store.expect_list().returning(|_, _| Ok(vec![]));

            let mut storage = MockStorage::new();
            storage.api_user_store = Some(Arc::new(user_store));
            storage.access_group_store = Some(Arc::new(group_store));

            mock_context_with_groups(
                Arc::new(storage),
                vec![PresetGroupConfig {
                    name: "admins".to_string(),
                    permissions: vec![VPermission::CreateGroup].into(),
                }],
            )
            .await
        };

        let caller = Caller {
            principal: Principal::User(user_id),
            permissions: vec![
                VPermission::GetApiUsersAll,
                VPermission::GetGroupsAll,
                VPermission::ManageGroupMembershipsAll,
                // Required to grant the permissions held by the group
                VPermission::CreateGroup,
            ]
            .into(),
            extensions: Default::default(),
        };

        let ctx = ctx_with_memberships(BTreeSet::new()).await;
        let added = ctx
            .add_api_user_to_group(&caller, &user_id, &group_id)
            .await
            .unwrap();
        assert_eq!(BTreeSet::from([group_id]), added.user.groups);

        // Leaving the group takes away CreateGroup, which this caller can not grant, so it may
        // not remove the user even though it can manage the group's membership
        let cannot_grant = Caller {
            principal: Principal::User(user_id),
            permissions: vec![
                VPermission::GetApiUsersAll,
                VPermission::GetGroupsAll,
                VPermission::ManageGroupMembershipsAll,
            ]
            .into(),
            extensions: Default::default(),
        };
        let ctx = ctx_with_memberships(BTreeSet::from([group_id])).await;
        let refused = ctx
            .remove_api_user_from_group(&cannot_grant, &user_id, &group_id)
            .await;
        assert!(matches!(
            refused,
            Err(crate::response::ResourceError::Restricted)
        ));

        let ctx = ctx_with_memberships(BTreeSet::from([group_id])).await;
        let removed = ctx
            .remove_api_user_from_group(&caller, &user_id, &group_id)
            .await
            .unwrap();
        assert!(removed.user.groups.is_empty());
    }

    /// Two preset groups with the same name resolve to the same id, and mapper rules could
    /// not distinguish between them
    #[tokio::test]
    async fn test_duplicate_preset_group_names_are_rejected() {
        let MockKey { signer, verifier } = mock_key("test");
        let group = |name: &str| PresetGroupConfig {
            name: name.to_string(),
            permissions: Permissions::<VPermission>::new(),
        };

        let builder = VContextBuilder::<VPermission>::new()
            .with_public_url("https://test_public_url".to_string())
            .with_storage(Arc::new(MockStorage::new()))
            .with_keys(vec![signer, verifier])
            .with_groups(vec![group("admins"), group("admins")]);
        #[cfg(feature = "sagas")]
        let builder = builder.with_saga_backend(TypedUuid::new_v4(), None);

        match builder.build().await {
            Err(VContextBuilderError::DuplicateGroupName(name)) => assert_eq!("admins", name),
            other => panic!(
                "Expected to receive VContextBuilderError::DuplicateGroupName error. Instead found {:?}",
                other.map(|_| ())
            ),
        }
    }

    /// A preset group naming a permission that no longer exists is outdated configuration
    #[tokio::test]
    async fn test_preset_group_with_unsupported_permission_is_rejected() {
        let MockKey { signer, verifier } = mock_key("test");
        let permissions: Permissions<VPermission> =
            serde_json::from_value(serde_json::json!(["CreateGroup", "CreateMapper"])).unwrap();

        let builder = VContextBuilder::<VPermission>::new()
            .with_public_url("https://test_public_url".to_string())
            .with_storage(Arc::new(MockStorage::new()))
            .with_keys(vec![signer, verifier])
            .with_groups(vec![PresetGroupConfig {
                name: "admins".to_string(),
                permissions,
            }]);
        #[cfg(feature = "sagas")]
        let builder = builder.with_saga_backend(TypedUuid::new_v4(), None);

        match builder.build().await {
            Err(VContextBuilderError::UnsupportedGroupPermission { group, permission }) => {
                assert_eq!("admins", group);
                assert_eq!("\"CreateMapper\"", permission);
            }
            other => panic!(
                "Expected to receive VContextBuilderError::UnsupportedGroupPermission error. Instead found {:?}",
                other.map(|_| ())
            ),
        }
    }

    /// A stored group that shares its name with a preset group makes the group that a mapper
    /// rule refers to ambiguous, and can not be resolved at runtime
    #[tokio::test]
    async fn test_preset_group_name_conflicting_with_stored_group_is_rejected() {
        let mut group_store = MockAccessGroupStore::new();
        group_store.expect_list().returning(|_, _| {
            Ok(vec![AccessGroup {
                id: TypedUuid::new_v4(),
                name: "admins".to_string(),
                permissions: Permissions::<VPermission>::new(),
                source: AccessGroupSource::Dynamic,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            }])
        });

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(group_store));

        match build_ctx_with_groups(
            Arc::new(storage),
            vec![PresetGroupConfig {
                name: "admins".to_string(),
                permissions: Permissions::<VPermission>::new(),
            }],
        )
        .await
        {
            Err(VContextBuilderError::ConflictingGroupName(name)) => assert_eq!("admins", name),
            other => panic!(
                "Expected to receive VContextBuilderError::ConflictingGroupName error. Instead found {:?}",
                other.map(|_| ())
            ),
        }
    }

    /// The check for stored groups that conflict with preset groups can not be skipped, and
    /// so a storage failure fails context creation
    #[tokio::test]
    async fn test_preset_group_conflict_check_failure_is_fatal() {
        let mut group_store = MockAccessGroupStore::new();
        group_store
            .expect_list()
            .returning(|_, _| Err(StoreError::Unknown));

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(group_store));

        match build_ctx_with_groups(
            Arc::new(storage),
            vec![PresetGroupConfig {
                name: "admins".to_string(),
                permissions: Permissions::<VPermission>::new(),
            }],
        )
        .await
        {
            Err(VContextBuilderError::Store(_)) => (),
            other => panic!(
                "Expected to receive VContextBuilderError::Store error. Instead found {:?}",
                other.map(|_| ())
            ),
        }
    }

    #[tokio::test]
    async fn test_must_specify_storage_pool_or_url() {
        let result = VContextBuilder::<VPermission>::new().build().await;

        match result {
            Ok(_) => {
                panic!("Expected to receive PostgresError::MissingRequiredConfiguration error")
            }
            Err(VContextBuilderError::MissingRequiredConfiguration(a)) => {
                assert_eq!(a, "storage");
            }
            Err(other) => panic!(
                "Expected to receive PostgresError::MissingRequiredConfiguration error. Instead found {:?}",
                other
            ),
        }
    }

    #[tokio::test]
    async fn test_must_specify_only_one_of_storage_url_or_pool() {
        let result = VContextBuilder::<VPermission>::new()
            .with_storage(Arc::new(MockStorage::new()))
            .with_storage_url("postgres://user:password@localhost:5432/db".to_string())
            .build()
            .await;

        match result {
            Ok(_) => {
                panic!("Expected to receive PostgresError::MissingRequiredConfiguration error")
            }
            Err(VContextBuilderError::ConfigConflict(a, b)) => {
                assert_eq!(a, "storage");
                assert_eq!(b, "storage_url");
            }
            Err(other) => panic!(
                "Expected to receive PostgresError::MissingRequiredConfiguration error. Instead found {:?}",
                other
            ),
        }
    }

    /// Build a context holding one link request that moves a provider from
    /// the source user to the target user.
    async fn link_context(
        source_id: TypedUuid<UserId>,
        target_id: TypedUuid<UserId>,
    ) -> (VContext<VPermission>, LinkRequest) {
        let provider = ApiUserProvider {
            id: TypedUuid::new_v4(),
            user_id: source_id,
            provider: "test".to_string(),
            provider_id: "test_id".to_string(),
            emails: vec![],
            display_names: vec![],
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        };
        let link_request = LinkRequest {
            id: TypedUuid::new_v4(),
            source_provider_id: provider.id,
            source_user_id: source_id,
            target_user_id: target_id,
            secret_signature: String::new(),
            created_at: Utc::now(),
            expires_at: Utc::now() + TimeDelta::try_minutes(5).unwrap(),
            completed_at: None,
        };

        let mut provider_store = MockApiUserProviderStore::new();
        let stored = provider.clone();
        provider_store
            .expect_get()
            .returning(move |_, _| Ok(Some(stored.clone())));
        provider_store.expect_transfer().returning(move |new, _| {
            Ok(ApiUserProvider {
                user_id: new.user_id,
                ..provider.clone()
            })
        });

        let mut link_store = MockLinkRequestStore::new();
        let stored = link_request.clone();
        link_store
            .expect_upsert()
            .returning(move |_| Ok(stored.clone()));

        let mut storage = MockStorage::new();
        storage.api_user_provider_store = Some(Arc::new(provider_store));
        storage.link_request_store = Some(Arc::new(link_store));

        (mock_context(Arc::new(storage)).await, link_request)
    }

    fn link_caller(
        target_id: TypedUuid<UserId>,
        source_id: TypedUuid<UserId>,
    ) -> Caller<VPermission> {
        Caller {
            principal: Principal::User(target_id),
            permissions: vec![
                VPermission::GetApiUser(source_id),
                VPermission::ManageApiUser(source_id),
            ]
            .into(),
            extensions: Default::default(),
        }
    }

    /// The target user may complete a link through a credential that has no
    /// boundary.
    #[tokio::test]
    async fn link_from_unbounded_credential_is_allowed() {
        let (source_id, target_id) = (TypedUuid::new_v4(), TypedUuid::new_v4());
        let (ctx, link_request) = link_context(source_id, target_id).await;

        let mut caller = link_caller(target_id, source_id);
        caller.insert(UnboundedCredential);

        let provider = ctx
            .complete_link_request(&caller, link_request)
            .await
            .expect("the target user should be able to complete a link");

        assert_eq!(provider.user_id, target_id);
    }

    /// A bounded credential for the target user must not complete a link, even
    /// when it may manage the source user. The linked identity would sign in
    /// as the target user with full access.
    #[tokio::test]
    async fn link_from_bounded_credential_is_rejected() {
        let (source_id, target_id) = (TypedUuid::new_v4(), TypedUuid::new_v4());
        let (ctx, link_request) = link_context(source_id, target_id).await;

        let caller = link_caller(target_id, source_id);

        let result = ctx.complete_link_request(&caller, link_request).await;

        assert!(
            result.is_err(),
            "a bounded credential completed a link; provider = {:?}",
            result,
        );
    }

    /// Only the target user may complete a link, even through a credential
    /// that has no boundary.
    #[tokio::test]
    async fn link_for_another_user_is_rejected() {
        let (source_id, target_id) = (TypedUuid::new_v4(), TypedUuid::new_v4());
        let (ctx, link_request) = link_context(source_id, target_id).await;

        let mut caller = link_caller(TypedUuid::new_v4(), source_id);
        caller.insert(UnboundedCredential);

        let result = ctx.complete_link_request(&caller, link_request).await;

        assert!(
            result.is_err(),
            "a link was completed by a user other than the target; provider = {:?}",
            result,
        );
    }

    /// Providers that differ only in case predate case insensitive ids. The exact match is the
    /// one that has been logged in to.
    #[test]
    fn test_exact_provider_chosen_when_ambiguous() {
        let provider = |provider_id: &str| ApiUserProvider {
            id: TypedUuid::new_v4(),
            user_id: TypedUuid::new_v4(),
            provider: "magic-link".to_string(),
            provider_id: provider_id.to_string(),
            emails: vec![],
            display_names: vec![],
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        };
        let upper = provider("Bob@Example.com");
        let lower = provider("bob@example.com");

        let chosen = VContext::<VPermission>::exact_provider_if_ambiguous(
            "bob@example.com",
            vec![upper.clone(), lower.clone()],
        );
        assert_eq!(vec![lower.clone()], chosen);

        // A single match is used whatever its case
        let chosen = VContext::<VPermission>::exact_provider_if_ambiguous(
            "BOB@example.com",
            vec![upper.clone()],
        );
        assert_eq!(vec![upper.clone()], chosen);

        // Without an exact match the ambiguity is left for the caller to refuse
        let chosen = VContext::<VPermission>::exact_provider_if_ambiguous(
            "BOB@EXAMPLE.COM",
            vec![upper.clone(), lower.clone()],
        );
        assert_eq!(2, chosen.len());
    }
}

#[cfg(test)]
pub(crate) mod test_mocks {
    use async_trait::async_trait;
    use chrono::Utc;
    use newtype_uuid::{GenericUuid, TypedUuid};
    use std::{collections::HashMap, sync::Arc};
    use uuid::Uuid;
    #[cfg(feature = "sagas")]
    use v_model::saga::{
        db::{ModelSagaCachedState, NewSagaEventModel, NewSagaModel, SagaEventModel, SagaModel},
        storage::{
            MockSagaEventStore, MockSagaStore, SagaEventFilter, SagaEventStore, SagaFilter,
            SagaStore,
        },
        view::{SagaExecNodeId, SagaId},
    };
    #[cfg(feature = "sagas")]
    use v_model::storage::SortDirection;
    use v_model::{
        AccessGroupId, AccessToken, AccessTokenId, ApiKey, ApiKeyId, ApiUserContactEmail,
        ApiUserProvider, LinkRequestId, LoginAttemptId, MagicLink, MagicLinkAttempt,
        MagicLinkAttemptId, MagicLinkId, MagicLinkRedirectUri, MagicLinkRedirectUriId,
        MagicLinkSecret, MagicLinkSecretId, MapperId, NewAccessGroup, NewAccessToken, NewApiKey,
        NewApiUser, NewApiUserContactEmail, NewApiUserProvider, NewLoginAttempt, NewMagicLink,
        NewMagicLinkAttempt, NewMagicLinkRedirectUri, NewMagicLinkSecret, NewMapper, OAuthClientId,
        OAuthRedirectUriId, OAuthSecretId, UserContactEmailId, UserId, UserProviderId,
        permissions::{Caller, Principal},
        schema_ext::MagicLinkAttemptState,
        storage::{
            AccessGroupStore, AccessTokenStore, ApiKeyStore, ApiUserContactEmailStore,
            ApiUserProviderStore, ApiUserStore, LinkRequestStore, ListPagination,
            LoginAttemptStore, MagicLinkAttemptFilter, MagicLinkAttemptStore, MagicLinkFilter,
            MagicLinkRedirectUriStore, MagicLinkSecretStore, MagicLinkStore, MapperEventStore,
            MapperStore, MockAccessGroupStore, MockAccessTokenStore, MockApiKeyStore,
            MockApiUserContactEmailStore, MockApiUserProviderStore, MockApiUserStore,
            MockLinkRequestStore, MockLoginAttemptStore, MockMagicLinkAttemptStore,
            MockMagicLinkRedirectUriStore, MockMagicLinkSecretStore, MockMagicLinkStore,
            MockMapperEventStore, MockMapperStore, MockOAuthClientAssertionStore,
            MockOAuthClientKeyStore, MockOAuthClientRedirectUriStore, MockOAuthClientSecretStore,
            MockOAuthClientStore, MockServiceAccountStore, MockServiceAccountTokenStore,
            OAuthClientAssertionStore, OAuthClientKeyFilter, OAuthClientKeyStore,
            OAuthClientRedirectUriStore, OAuthClientSecretStore, OAuthClientStore,
            ServiceAccountStore, ServiceAccountTokenStore, StoreError,
        },
    };

    use crate::{
        VContextBuilder, VContextBuilderError,
        config::{
            JwtConfig, ResolvedOAuthConfig, ResolvedOAuthWebConfig, ResolvedOAuthWebProxyConfig,
        },
        endpoints::login::oauth::{
            OAuthProviderName, remote::google::GoogleOAuthProvider,
            remote::zendesk::ZendeskOAuthProvider,
        },
        mapper::DefaultMappingEngine,
        permissions::VPermission,
        util::tests::{MockKey, mock_key},
    };

    use super::{PresetGroupConfig, VContext};

    /// An event store that accepts every event, and lists none
    pub fn recording_event_store() -> v_model::storage::MockMapperEventStore {
        let mut store = v_model::storage::MockMapperEventStore::new();
        store.expect_list().returning(|_, _| Ok(vec![]));
        store.expect_record().returning(|event| {
            Ok(v_model::MapperEvent {
                id: event.id,
                mapper_id: event.mapper_id,
                mapper_name: event.mapper_name.clone(),
                event: event.event,
                user_id: event.user_id,
                actor: event.actor,
                rule: event.rule.clone(),
                source: event.source,
                created_at: Utc::now(),
            })
        });
        store
    }

    // Construct a mock context that can be used in tests
    pub async fn mock_context(storage: Arc<MockStorage>) -> VContext<VPermission> {
        mock_context_with_groups(storage, Vec::new()).await
    }

    // Attempt to construct a context that has been configured with preset groups
    #[allow(clippy::result_large_err)]
    pub async fn build_ctx_with_groups(
        storage: Arc<MockStorage>,
        groups: Vec<PresetGroupConfig<VPermission>>,
    ) -> Result<VContext<VPermission>, VContextBuilderError> {
        let MockKey { signer, verifier } = mock_key("test");
        let builder = VContextBuilder::<VPermission>::new()
            .with_public_url("https://test_public_url".to_string())
            .with_storage(storage)
            .with_jwt_expiration(JwtConfig::default().default_expiration)
            .with_groups(groups)
            .with_keys(vec![signer, verifier]);
        #[cfg(feature = "sagas")]
        let builder = builder.with_saga_backend(TypedUuid::new_v4(), None);
        builder.build().await
    }

    // Construct a mock context that has been configured with preset groups
    pub async fn mock_context_with_groups(
        storage: Arc<MockStorage>,
        groups: Vec<PresetGroupConfig<VPermission>>,
    ) -> VContext<VPermission> {
        let mut ctx = build_ctx_with_groups(storage, groups).await.unwrap();

        let mapping_engine = Arc::new(DefaultMappingEngine);
        ctx.mapping.set_engine(Some(mapping_engine));

        ctx.auth.insert_oauth_provider(
            OAuthProviderName::Google,
            Box::new(move || {
                Box::new(GoogleOAuthProvider::new(
                    ResolvedOAuthConfig {
                        device: None,
                        web: Some(ResolvedOAuthWebConfig {
                            remote_client_id: "google_web_client_id".to_string(),
                            remote_client_secret: "google_web_client_secret".to_string().into(),
                        }),
                        proxy_web: None,
                    },
                    "https://test_public_url".to_string(),
                    None,
                ))
            }),
        );

        ctx.auth.insert_oauth_provider(
            OAuthProviderName::Zendesk,
            Box::new(move || {
                Box::new(ZendeskOAuthProvider::new(
                    ResolvedOAuthConfig {
                        device: None,
                        web: Some(ResolvedOAuthWebConfig {
                            remote_client_id: "zendesk_web_client_id".to_string(),
                            remote_client_secret: "zendesk_web_client_secret".to_string().into(),
                        }),
                        proxy_web: Some(ResolvedOAuthWebProxyConfig {
                            client_id: TypedUuid::new_v4(),
                            redirect_uri: "https://test_public_url/pkce-callback".to_string(),
                            proxy_port: 1234,
                        }),
                    },
                    "https://test_public_url".to_string(),
                    "subdomain".to_string(),
                    None,
                ))
            }),
        );

        ctx
    }

    // Construct a mock storage engine that can be wrapped in an ApiContext for testing
    pub struct MockStorage {
        pub api_user_store: Option<Arc<MockApiUserStore<VPermission>>>,
        pub api_user_token_store: Option<Arc<MockApiKeyStore<VPermission>>>,
        pub api_user_contact_email_store: Option<Arc<MockApiUserContactEmailStore>>,
        pub api_user_provider_store: Option<Arc<MockApiUserProviderStore>>,
        pub access_token_store: Option<Arc<MockAccessTokenStore>>,
        pub login_attempt_store: Option<Arc<MockLoginAttemptStore>>,
        pub oauth_client_store: Option<Arc<MockOAuthClientStore>>,
        pub oauth_client_secret_store: Option<Arc<MockOAuthClientSecretStore>>,
        pub oauth_client_redirect_uri_store: Option<Arc<MockOAuthClientRedirectUriStore>>,
        pub oauth_client_key_store: Option<Arc<MockOAuthClientKeyStore>>,
        pub oauth_client_assertion_store: Option<Arc<MockOAuthClientAssertionStore>>,
        pub service_account_store: Option<Arc<MockServiceAccountStore<VPermission>>>,
        pub service_account_token_store: Option<Arc<MockServiceAccountTokenStore>>,
        pub access_group_store: Option<Arc<MockAccessGroupStore<VPermission>>>,
        pub mapper_store: Option<Arc<MockMapperStore>>,
        pub mapper_event_store: Option<Arc<MockMapperEventStore>>,
        pub link_request_store: Option<Arc<MockLinkRequestStore>>,
        pub magic_link_store: Option<Arc<MockMagicLinkStore>>,
        pub magic_link_secret_store: Option<Arc<MockMagicLinkSecretStore>>,
        pub magic_link_redirect_store: Option<Arc<MockMagicLinkRedirectUriStore>>,
        pub magic_link_attempt_store: Option<Arc<MockMagicLinkAttemptStore>>,
        #[cfg(feature = "sagas")]
        pub saga_store: Option<Arc<MockSagaStore>>,
        #[cfg(feature = "sagas")]
        pub saga_event_store: Option<Arc<MockSagaEventStore>>,
    }

    impl MockStorage {
        pub fn new() -> Self {
            Self {
                api_user_store: None,
                api_user_token_store: None,
                api_user_contact_email_store: None,
                api_user_provider_store: None,
                access_token_store: None,
                login_attempt_store: None,
                oauth_client_store: None,
                oauth_client_secret_store: None,
                oauth_client_redirect_uri_store: None,
                oauth_client_key_store: None,
                oauth_client_assertion_store: None,
                service_account_store: None,
                service_account_token_store: None,
                access_group_store: None,
                mapper_store: None,
                mapper_event_store: None,
                link_request_store: None,
                magic_link_store: None,
                magic_link_secret_store: None,
                magic_link_redirect_store: None,
                magic_link_attempt_store: None,
                #[cfg(feature = "sagas")]
                saga_store: None,
                #[cfg(feature = "sagas")]
                saga_event_store: None,
            }
        }
    }

    #[async_trait]
    impl ApiUserStore<VPermission> for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<UserId>,
            deleted: bool,
        ) -> Result<Option<v_model::ApiUserInfo<VPermission>>, v_model::storage::StoreError>
        {
            self.api_user_store.as_ref().unwrap().get(id, deleted).await
        }

        async fn list(
            &self,
            filter: v_model::storage::ApiUserFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::ApiUserInfo<VPermission>>, v_model::storage::StoreError> {
            self.api_user_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn create(
            &self,
            api_user: NewApiUser<VPermission>,
        ) -> Result<v_model::ApiUserInfo<VPermission>, v_model::storage::StoreError> {
            self.api_user_store.as_ref().unwrap().create(api_user).await
        }

        async fn update(
            &self,
            api_user: NewApiUser<VPermission>,
            expected_generation: i64,
        ) -> Result<Option<v_model::ApiUserInfo<VPermission>>, v_model::storage::StoreError>
        {
            self.api_user_store
                .as_ref()
                .unwrap()
                .update(api_user, expected_generation)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<UserId>,
        ) -> Result<Option<v_model::ApiUserInfo<VPermission>>, v_model::storage::StoreError>
        {
            self.api_user_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl ApiKeyStore<VPermission> for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<ApiKeyId>,
            deleted: bool,
        ) -> Result<Option<ApiKey<VPermission>>, v_model::storage::StoreError> {
            self.api_user_token_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::ApiKeyFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<ApiKey<VPermission>>, v_model::storage::StoreError> {
            self.api_user_token_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            token: NewApiKey<VPermission>,
        ) -> Result<ApiKey<VPermission>, v_model::storage::StoreError> {
            self.api_user_token_store
                .as_ref()
                .unwrap()
                .upsert(token)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<ApiKeyId>,
        ) -> Result<Option<ApiKey<VPermission>>, v_model::storage::StoreError> {
            self.api_user_token_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl ApiUserContactEmailStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<UserContactEmailId>,
            deleted: bool,
        ) -> Result<Option<ApiUserContactEmail>, v_model::storage::StoreError> {
            self.api_user_contact_email_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::ApiUserContactEmailFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<ApiUserContactEmail>, v_model::storage::StoreError> {
            self.api_user_contact_email_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            provider: NewApiUserContactEmail,
        ) -> Result<ApiUserContactEmail, v_model::storage::StoreError> {
            self.api_user_contact_email_store
                .as_ref()
                .unwrap()
                .upsert(provider)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<UserContactEmailId>,
        ) -> Result<Option<ApiUserContactEmail>, v_model::storage::StoreError> {
            self.api_user_contact_email_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl ApiUserProviderStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<UserProviderId>,
            deleted: bool,
        ) -> Result<Option<ApiUserProvider>, v_model::storage::StoreError> {
            self.api_user_provider_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::ApiUserProviderFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<ApiUserProvider>, v_model::storage::StoreError> {
            self.api_user_provider_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            provider: NewApiUserProvider,
        ) -> Result<ApiUserProvider, v_model::storage::StoreError> {
            self.api_user_provider_store
                .as_ref()
                .unwrap()
                .upsert(provider)
                .await
        }

        async fn transfer(
            &self,
            provider: NewApiUserProvider,
            current_api_user_id: TypedUuid<UserId>,
        ) -> Result<ApiUserProvider, v_model::storage::StoreError> {
            self.api_user_provider_store
                .as_ref()
                .unwrap()
                .transfer(provider, current_api_user_id)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<UserProviderId>,
        ) -> Result<Option<ApiUserProvider>, v_model::storage::StoreError> {
            self.api_user_provider_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl AccessTokenStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<AccessTokenId>,
            revoked: bool,
        ) -> Result<Option<v_model::AccessToken>, v_model::storage::StoreError> {
            self.access_token_store
                .as_ref()
                .unwrap()
                .get(id, revoked)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::AccessTokenFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::AccessToken>, v_model::storage::StoreError> {
            self.access_token_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            token: NewAccessToken,
        ) -> Result<v_model::AccessToken, v_model::storage::StoreError> {
            self.access_token_store
                .as_ref()
                .unwrap()
                .upsert(token)
                .await
        }
    }

    #[async_trait]
    impl LoginAttemptStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<LoginAttemptId>,
        ) -> Result<Option<v_model::LoginAttempt>, v_model::storage::StoreError> {
            self.login_attempt_store.as_ref().unwrap().get(id).await
        }

        async fn list(
            &self,
            filter: v_model::storage::LoginAttemptFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::LoginAttempt>, v_model::storage::StoreError> {
            self.login_attempt_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            attempt: NewLoginAttempt,
        ) -> Result<v_model::LoginAttempt, v_model::storage::StoreError> {
            self.login_attempt_store
                .as_ref()
                .unwrap()
                .upsert(attempt)
                .await
        }

        async fn update_if_state(
            &self,
            attempt: NewLoginAttempt,
            expected_state: v_model::LoginAttemptState,
        ) -> Result<v_model::LoginAttempt, v_model::storage::StoreError> {
            self.login_attempt_store
                .as_ref()
                .unwrap()
                .update_if_state(attempt, expected_state)
                .await
        }
    }

    #[async_trait]
    impl OAuthClientStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<OAuthClientId>,
            deleted: bool,
        ) -> Result<Option<v_model::OAuthClient>, v_model::storage::StoreError> {
            self.oauth_client_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::OAuthClientFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::OAuthClient>, v_model::storage::StoreError> {
            self.oauth_client_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            client: v_model::NewOAuthClient,
        ) -> Result<v_model::OAuthClient, v_model::storage::StoreError> {
            self.oauth_client_store
                .as_ref()
                .unwrap()
                .upsert(client)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<OAuthClientId>,
        ) -> Result<Option<v_model::OAuthClient>, v_model::storage::StoreError> {
            self.oauth_client_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl OAuthClientSecretStore for MockStorage {
        async fn upsert(
            &self,
            secret: v_model::NewOAuthClientSecret,
        ) -> Result<v_model::OAuthClientSecret, v_model::storage::StoreError> {
            self.oauth_client_secret_store
                .as_ref()
                .unwrap()
                .upsert(secret)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<OAuthSecretId>,
        ) -> Result<Option<v_model::OAuthClientSecret>, v_model::storage::StoreError> {
            self.oauth_client_secret_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl OAuthClientRedirectUriStore for MockStorage {
        async fn upsert(
            &self,
            redirect_uri: v_model::NewOAuthClientRedirectUri,
        ) -> Result<v_model::OAuthClientRedirectUri, v_model::storage::StoreError> {
            self.oauth_client_redirect_uri_store
                .as_ref()
                .unwrap()
                .upsert(redirect_uri)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<OAuthRedirectUriId>,
        ) -> Result<Option<v_model::OAuthClientRedirectUri>, v_model::storage::StoreError> {
            self.oauth_client_redirect_uri_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl OAuthClientKeyStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<v_model::OAuthClientKeyId>,
            deleted: bool,
        ) -> Result<Option<v_model::OAuthClientKey>, StoreError> {
            self.oauth_client_key_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: OAuthClientKeyFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::OAuthClientKey>, StoreError> {
            self.oauth_client_key_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn insert(
            &self,
            key: v_model::NewOAuthClientKey,
        ) -> Result<v_model::OAuthClientKey, StoreError> {
            self.oauth_client_key_store
                .as_ref()
                .unwrap()
                .insert(key)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<v_model::OAuthClientKeyId>,
        ) -> Result<Option<v_model::OAuthClientKey>, StoreError> {
            self.oauth_client_key_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl OAuthClientAssertionStore for MockStorage {
        async fn record(
            &self,
            assertion: v_model::NewOAuthClientAssertion,
        ) -> Result<v_model::OAuthClientAssertion, StoreError> {
            self.oauth_client_assertion_store
                .as_ref()
                .unwrap()
                .record(assertion)
                .await
        }

        async fn delete_expired(&self, before: chrono::DateTime<Utc>) -> Result<usize, StoreError> {
            self.oauth_client_assertion_store
                .as_ref()
                .unwrap()
                .delete_expired(before)
                .await
        }
    }

    #[async_trait]
    impl ServiceAccountStore<VPermission> for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<OAuthClientId>,
        ) -> Result<Option<v_model::ServiceAccount<VPermission>>, StoreError> {
            self.service_account_store.as_ref().unwrap().get(id).await
        }

        async fn create(
            &self,
            account: v_model::NewServiceAccount<VPermission>,
        ) -> Result<v_model::ServiceAccount<VPermission>, StoreError> {
            self.service_account_store
                .as_ref()
                .unwrap()
                .create(account)
                .await
        }

        async fn update(
            &self,
            account: v_model::NewServiceAccount<VPermission>,
            expected_generation: i64,
        ) -> Result<Option<v_model::ServiceAccount<VPermission>>, StoreError> {
            self.service_account_store
                .as_ref()
                .unwrap()
                .update(account, expected_generation)
                .await
        }
    }

    #[async_trait]
    impl ServiceAccountTokenStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<v_model::ServiceAccountTokenId>,
            revoked: bool,
        ) -> Result<Option<v_model::ServiceAccountToken>, StoreError> {
            self.service_account_token_store
                .as_ref()
                .unwrap()
                .get(id, revoked)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::ServiceAccountTokenFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::ServiceAccountToken>, StoreError> {
            self.service_account_token_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn create(
            &self,
            token: v_model::NewServiceAccountToken,
        ) -> Result<v_model::ServiceAccountToken, StoreError> {
            self.service_account_token_store
                .as_ref()
                .unwrap()
                .create(token)
                .await
        }

        async fn revoke(
            &self,
            id: &TypedUuid<v_model::ServiceAccountTokenId>,
        ) -> Result<Option<v_model::ServiceAccountToken>, StoreError> {
            self.service_account_token_store
                .as_ref()
                .unwrap()
                .revoke(id)
                .await
        }
    }

    #[async_trait]
    impl AccessGroupStore<VPermission> for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<AccessGroupId>,
            deleted: bool,
        ) -> Result<Option<v_model::AccessGroup<VPermission>>, v_model::storage::StoreError>
        {
            self.access_group_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::AccessGroupFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::AccessGroup<VPermission>>, v_model::storage::StoreError> {
            self.access_group_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            group: &NewAccessGroup<VPermission>,
        ) -> Result<v_model::AccessGroup<VPermission>, v_model::storage::StoreError> {
            self.access_group_store
                .as_ref()
                .unwrap()
                .upsert(group)
                .await
        }

        async fn update(
            &self,
            group: &NewAccessGroup<VPermission>,
            expected_generation: i64,
        ) -> Result<Option<v_model::AccessGroup<VPermission>>, v_model::storage::StoreError>
        {
            self.access_group_store
                .as_ref()
                .unwrap()
                .update(group, expected_generation)
                .await
        }

        async fn delete(
            &self,
            id: &TypedUuid<AccessGroupId>,
        ) -> Result<Option<v_model::AccessGroup<VPermission>>, v_model::storage::StoreError>
        {
            self.access_group_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl MapperStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<MapperId>,
            used: bool,
            deleted: bool,
        ) -> Result<Option<v_model::Mapper>, v_model::storage::StoreError> {
            self.mapper_store
                .as_ref()
                .unwrap()
                .get(id, used, deleted)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::MapperFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::Mapper>, v_model::storage::StoreError> {
            self.mapper_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            new_mapper: &NewMapper,
        ) -> Result<v_model::Mapper, v_model::storage::StoreError> {
            self.mapper_store.as_ref().unwrap().upsert(new_mapper).await
        }

        async fn delete(
            &self,
            id: &TypedUuid<MapperId>,
        ) -> Result<Option<v_model::Mapper>, v_model::storage::StoreError> {
            self.mapper_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl MapperEventStore for MockStorage {
        async fn record(
            &self,
            event: &v_model::NewMapperEvent,
        ) -> Result<v_model::MapperEvent, v_model::storage::StoreError> {
            self.mapper_event_store
                .as_ref()
                .unwrap()
                .record(event)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::MapperEventFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::MapperEvent>, v_model::storage::StoreError> {
            self.mapper_event_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }
    }

    #[async_trait]
    impl LinkRequestStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<LinkRequestId>,
            expired: bool,
            completed: bool,
        ) -> Result<Option<v_model::LinkRequest>, v_model::storage::StoreError> {
            self.link_request_store
                .as_ref()
                .unwrap()
                .get(id, expired, completed)
                .await
        }

        async fn list(
            &self,
            filter: v_model::storage::LinkRequestFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<v_model::LinkRequest>, v_model::storage::StoreError> {
            self.link_request_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }

        async fn upsert(
            &self,
            request: &v_model::NewLinkRequest,
        ) -> Result<v_model::LinkRequest, v_model::storage::StoreError> {
            self.link_request_store
                .as_ref()
                .unwrap()
                .upsert(request)
                .await
        }
    }

    #[async_trait]
    impl MagicLinkStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<MagicLinkId>,
            deleted: bool,
        ) -> Result<Option<MagicLink>, StoreError> {
            self.magic_link_store
                .as_ref()
                .unwrap()
                .get(id, deleted)
                .await
        }
        async fn list(
            &self,
            filter: MagicLinkFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<MagicLink>, StoreError> {
            self.magic_link_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }
        async fn upsert(&self, client: NewMagicLink) -> Result<MagicLink, StoreError> {
            self.magic_link_store.as_ref().unwrap().upsert(client).await
        }
        async fn delete(
            &self,
            id: &TypedUuid<MagicLinkId>,
        ) -> Result<Option<MagicLink>, StoreError> {
            self.magic_link_store.as_ref().unwrap().delete(id).await
        }
    }

    #[async_trait]
    impl MagicLinkRedirectUriStore for MockStorage {
        async fn upsert(
            &self,
            redirect_uri: NewMagicLinkRedirectUri,
        ) -> Result<MagicLinkRedirectUri, StoreError> {
            self.magic_link_redirect_store
                .as_ref()
                .unwrap()
                .upsert(redirect_uri)
                .await
        }
        async fn delete(
            &self,
            id: &TypedUuid<MagicLinkRedirectUriId>,
        ) -> Result<Option<MagicLinkRedirectUri>, StoreError> {
            self.magic_link_redirect_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl MagicLinkSecretStore for MockStorage {
        async fn upsert(&self, secret: NewMagicLinkSecret) -> Result<MagicLinkSecret, StoreError> {
            self.magic_link_secret_store
                .as_ref()
                .unwrap()
                .upsert(secret)
                .await
        }
        async fn delete(
            &self,
            id: &TypedUuid<MagicLinkSecretId>,
        ) -> Result<Option<MagicLinkSecret>, StoreError> {
            self.magic_link_secret_store
                .as_ref()
                .unwrap()
                .delete(id)
                .await
        }
    }

    #[async_trait]
    impl MagicLinkAttemptStore for MockStorage {
        async fn get(
            &self,
            id: &TypedUuid<MagicLinkAttemptId>,
        ) -> Result<Option<MagicLinkAttempt>, StoreError> {
            self.magic_link_attempt_store
                .as_ref()
                .unwrap()
                .get(id)
                .await
        }
        async fn list(
            &self,
            filter: MagicLinkAttemptFilter,
            pagination: &ListPagination,
        ) -> Result<Vec<MagicLinkAttempt>, StoreError> {
            self.magic_link_attempt_store
                .as_ref()
                .unwrap()
                .list(filter, pagination)
                .await
        }
        async fn upsert(
            &self,
            attempt: NewMagicLinkAttempt,
        ) -> Result<MagicLinkAttempt, StoreError> {
            self.magic_link_attempt_store
                .as_ref()
                .unwrap()
                .upsert(attempt)
                .await
        }
        async fn transition(
            &self,
            id: &TypedUuid<MagicLinkAttemptId>,
            signature: &str,
            from: MagicLinkAttemptState,
            to: MagicLinkAttemptState,
        ) -> Result<Option<MagicLinkAttempt>, StoreError> {
            self.magic_link_attempt_store
                .as_ref()
                .unwrap()
                .transition(id, signature, from, to)
                .await
        }
    }

    #[cfg(feature = "sagas")]
    #[async_trait]
    impl SagaStore for MockStorage {
        async fn get(&self, saga_id: TypedUuid<SagaId>) -> Result<Option<SagaModel>, StoreError> {
            self.saga_store.as_ref().unwrap().get(saga_id).await
        }

        async fn list(
            &self,
            filters: Vec<SagaFilter>,
            pagination: &ListPagination,
            sort: SortDirection,
        ) -> Result<Vec<SagaModel>, StoreError> {
            self.saga_store
                .as_ref()
                .unwrap()
                .list(filters, pagination, sort)
                .await
        }

        async fn create(&self, new_saga: NewSagaModel) -> Result<SagaModel, StoreError> {
            self.saga_store.as_ref().unwrap().create(new_saga).await
        }

        async fn update_state(
            &self,
            saga_id: TypedUuid<SagaId>,
            state: ModelSagaCachedState,
        ) -> Result<Option<SagaModel>, StoreError> {
            self.saga_store
                .as_ref()
                .unwrap()
                .update_state(saga_id, state)
                .await
        }

        async fn try_claim(
            &self,
            saga_id: TypedUuid<SagaId>,
            node_id: TypedUuid<SagaExecNodeId>,
        ) -> Result<Option<SagaModel>, StoreError> {
            self.saga_store
                .as_ref()
                .unwrap()
                .try_claim(saga_id, node_id)
                .await
        }

        async fn release_claim(
            &self,
            saga_id: TypedUuid<SagaId>,
            node_id: TypedUuid<SagaExecNodeId>,
        ) -> Result<Option<SagaModel>, StoreError> {
            self.saga_store
                .as_ref()
                .unwrap()
                .release_claim(saga_id, node_id)
                .await
        }

        async fn delete(
            &self,
            saga_id: TypedUuid<SagaId>,
        ) -> Result<Option<SagaModel>, StoreError> {
            self.saga_store.as_ref().unwrap().delete(saga_id).await
        }
    }

    #[cfg(feature = "sagas")]
    #[async_trait]
    impl SagaEventStore for MockStorage {
        async fn list(
            &self,
            filters: Vec<SagaEventFilter>,
            pagination: &ListPagination,
        ) -> Result<Vec<SagaEventModel>, StoreError> {
            self.saga_event_store
                .as_ref()
                .unwrap()
                .list(filters, pagination)
                .await
        }

        async fn create(&self, new_event: NewSagaEventModel) -> Result<SagaEventModel, StoreError> {
            self.saga_event_store
                .as_ref()
                .unwrap()
                .create(new_event)
                .await
        }

        async fn delete_for_saga(&self, saga_id: TypedUuid<SagaId>) -> Result<u64, StoreError> {
            self.saga_event_store
                .as_ref()
                .unwrap()
                .delete_for_saga(saga_id)
                .await
        }
    }

    #[tokio::test]
    async fn test_generate_access_token_calls_store() {
        let mut storage = MockStorage::new();

        // Test data
        let api_user_id = TypedUuid::new_v4();
        let api_user_provider_id = TypedUuid::new_v4();

        // Setup the mock expectation for upsert
        let mut access_token_store = MockAccessTokenStore::new();
        access_token_store
            .expect_upsert()
            .withf(move |token| token.user_id == api_user_id && token.id != TypedUuid::default())
            .times(1)
            .returning(move |token| {
                Ok(AccessToken {
                    id: token.id,
                    user_id: token.user_id,
                    revoked_at: None,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                })
            });
        storage.access_token_store = Some(Arc::new(access_token_store));

        let ctx = mock_context(Arc::new(storage)).await;

        // Call the function
        let result = ctx
            .generate_access_token(
                &Caller {
                    principal: Principal::User(TypedUuid::from_untyped_uuid(Uuid::new_v4())),
                    permissions: vec![VPermission::CreateAccessToken].into(),
                    extensions: HashMap::default(),
                },
                &api_user_id,
                &api_user_provider_id,
                Uuid::new_v4(),
                vec![],
            )
            .await;

        // Verify the call succeeded
        assert!(result.is_ok());
    }
}
