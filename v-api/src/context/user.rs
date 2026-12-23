// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use newtype_uuid::{GenericUuid, TypedUuid};
use std::{collections::HashMap, error::Error, sync::Arc};
use thiserror::Error;
use tracing::{Instrument, info_span, instrument};
use uuid::Uuid;
use v_model::{
    AccessGroup, AccessToken, ApiKey, ApiKeyId, ApiUser, ApiUserContactEmail, ApiUserInfo,
    ApiUserProvider, ArcMap, NewAccessToken, NewApiKey, NewApiUser, NewApiUserContactEmail,
    NewApiUserProvider, Permissions, UserId, UserProviderId,
    permissions::{AsScope, Caller, Permission, PermissionError, PermissionStorage, Principal},
    storage::{
        AccessGroupFilter, AccessGroupStore, AccessTokenStore, ApiKeyFilter, ApiKeyStore,
        ApiUserContactEmailStore, ApiUserFilter, ApiUserProviderFilter, ApiUserProviderStore,
        ApiUserStore, ListPagination, StoreError,
    },
};

use crate::{
    VApiStorage,
    authn::{
        UserToken, Verify,
        jwt::{JwtSigner, JwtSignerError, UserClaims},
    },
    permissions::{VAppPermission, VPermission},
    response::{
        OptionalResource, ResourceError, ResourceResult, resource_conflict, resource_not_found,
        resource_restricted,
    },
};

/// A marker that is attached to a caller whose credential has no permission
/// boundary. Only [`UserContext::resolve_caller`] attaches this marker.
pub(crate) struct UnboundedCredential;

/// The principal that issued the credential of a caller. A caller whose
/// credential has no recorded issuer does not carry this extension.
pub(crate) struct CredentialIssuer(pub(crate) Principal);

/// Checks on the credential that a caller acts through
pub(crate) trait CallerCredential {
    /// Check whether the caller acts through a credential that the caller's
    /// own principal issued
    fn holds_owner_issued_credential(&self) -> bool;
}

impl<T: Permission> CallerCredential for Caller<T> {
    fn holds_owner_issued_credential(&self) -> bool {
        self.get::<CredentialIssuer>()
            .is_some_and(|issuer| issuer.0 == self.principal)
    }
}

/// A request to create an API key for a user.
#[derive(Debug, Clone)]
pub struct ApiKeyRequest<T> {
    pub id: TypedUuid<ApiKeyId>,
    pub user_id: TypedUuid<UserId>,
    pub key_signature: String,
    pub permission_boundary: Option<Permissions<T>>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug)]
pub enum BasePermissions<T: Permission> {
    Full,
    Restricted(Permissions<T>),
}

/// A verified credential of a user
struct Credential<T: Permission> {
    user_id: TypedUuid<UserId>,
    permissions: BasePermissions<T>,
    issuer: Option<Principal>,
}

#[derive(Debug, Error)]
pub enum UserContextError {
    #[error("permission boundary must be defined for a cross-user token")]
    BoundaryRequired,
    #[error("Failed to authenticate caller")]
    FailedToAuthenticate,
    #[error("Supplied API key is invalid")]
    InvalidKey,
    #[error("Supplied API token has an unknown id or has been revoked")]
    InvalidToken,
    #[error("JWT credential failed")]
    Jwt(#[from] JwtSignerError),
    #[error("Invalid scope: {0}")]
    Scope(#[from] PermissionError),
    #[error("Inner storage failure: {0}")]
    Storage(#[from] StoreError),
}

pub struct RegisteredAccessToken {
    pub access_token: AccessToken,
    pub signed_token: String,
    pub expires_in: i64,
}

pub type ExtensionError = Box<dyn Error + Send + Sync + 'static>;

#[async_trait]
pub trait CallerExtension<T>: Send + Sync + 'static {
    async fn inject(
        &self,
        user: &ApiUser<T>,
        extensions: &mut ArcMap,
    ) -> Result<(), ExtensionError>;
}
#[async_trait]
impl<T, F> CallerExtension<T> for F
where
    F: Fn(&ApiUser<T>, &mut ArcMap) -> Result<(), ExtensionError> + Send + Sync + 'static,
    T: VAppPermission,
{
    #[instrument(name = "CallerExtension::inject", skip_all)]
    async fn inject(
        &self,
        user: &ApiUser<T>,
        extensions: &mut ArcMap,
    ) -> Result<(), ExtensionError> {
        (self)(user, extensions)
    }
}

/// A change to the permissions or groups held directly by a user. Each kind of change carries
/// what is needed to check the caller's authority to make it.
enum UserChange<'a, T> {
    AddPermissions { permissions: Permissions<T> },
    RemovePermission { permission: &'a T },
    JoinGroup(&'a AccessGroup<T>),
    LeaveGroup(&'a AccessGroup<T>),
}

#[derive(Clone)]
pub struct UserContext<T> {
    caller_extension_handlers: Vec<Arc<dyn CallerExtension<T>>>,
    storage: Arc<dyn VApiStorage<T>>,
    preset_groups: Arc<Vec<AccessGroup<T>>>,
}

impl<T> UserContext<T>
where
    T: VAppPermission,
{
    pub fn new(storage: Arc<dyn VApiStorage<T>>) -> Self {
        Self {
            caller_extension_handlers: Vec::new(),
            storage,
            preset_groups: Arc::new(Vec::new()),
        }
    }

    pub fn set_storage(&mut self, storage: Arc<dyn VApiStorage<T>>) {
        self.storage = storage;
    }

    pub fn set_preset_groups(&mut self, groups: Vec<AccessGroup<T>>) {
        self.preset_groups = Arc::new(groups);
    }

    pub fn add_extension_handler(&mut self, handler: Arc<dyn CallerExtension<T>>) {
        self.caller_extension_handlers.push(handler);
    }

    #[instrument(name = "UserContext::get_extensions", skip(self, user), fields(user = ?user.id))]
    async fn get_extensions(&self, user: &ApiUser<T>) -> ArcMap {
        let mut extensions = HashMap::new();
        for handler in &self.caller_extension_handlers {
            // Handlers are not allowed to cause a login to fail. They only report errors
            if let Err(err) = handler.inject(user, &mut extensions).await {
                tracing::error!(?err, "Caller extension failed");
            }
        }

        extensions
    }

    #[instrument(name = "UserContext::get_caller", skip_all)]
    pub async fn get_caller<U>(
        &self,
        registration_user: &Caller<T>,
        verifier: &U,
        token: &UserToken,
    ) -> Result<Caller<T>, UserContextError>
    where
        U: Verify,
    {
        let credential = self
            .get_credential(registration_user, verifier, token)
            .await?;

        match self
            .get_api_user(registration_user, &credential.user_id)
            .await
        {
            ResourceResult::Ok(info) => {
                self.resolve_caller(&info, credential.permissions, credential.issuer)
                    .await
            }
            Err(ResourceError::Conflict) => {
                tracing::error!("User lookup resulted in a conflict. This should be impossible!");
                Err(UserContextError::FailedToAuthenticate)
            }
            Err(ResourceError::DoesNotExist) => {
                tracing::error!("User for verified token does not exist");
                Err(UserContextError::FailedToAuthenticate)
            }
            Err(ResourceError::Restricted) => {
                tracing::error!("Built in user did not have permission to retrieve caller");
                Err(UserContextError::FailedToAuthenticate)
            }
            Err(ResourceError::InternalError(err)) => {
                tracing::error!("Failed to lookup caller");
                Err(UserContextError::Storage(err))
            }
        }
    }

    #[instrument(name = "UserContext::resolve_caller", skip_all)]
    pub async fn resolve_caller(
        &self,
        info: &ApiUserInfo<T>,
        base_permissions: BasePermissions<T>,
        issuer: Option<Principal>,
    ) -> Result<Caller<T>, UserContextError> {
        let extensions = self.get_extensions(&info.user).await;

        // The permissions for the caller is the intersection of the user's permissions and the tokens permissions
        let user_permissions = self.get_user_permissions(&info.user, &extensions).await?;

        let combined_permissions = match &base_permissions {
            BasePermissions::Full => user_permissions.clone(),
            BasePermissions::Restricted(permissions) => {
                let token_permissions = <T as PermissionStorage>::expand(
                    permissions,
                    Some(&info.user),
                    Some(&user_permissions),
                    &extensions,
                );
                token_permissions.intersect(&user_permissions)
            }
        };

        tracing::trace!(token = ?base_permissions, user = ?user_permissions, combined = ?combined_permissions, "Computed caller permissions");

        let mut caller: Caller<T> = Caller {
            principal: Principal::User(info.user.id),
            permissions: combined_permissions.into_iter().collect::<Permissions<T>>(),
            extensions,
        };

        if let BasePermissions::Full = base_permissions {
            caller.insert(UnboundedCredential);
        }

        if let Some(issuer) = issuer {
            caller.insert(CredentialIssuer(issuer));
        }

        tracing::info!(?caller.principal, "Resolved caller");
        tracing::debug!(?caller.permissions, "Caller permissions");

        Ok(caller)
    }

    #[instrument(name = "UserContext::get_credential", skip_all, fields(caller = ?caller.principal))]
    async fn get_credential<U>(
        &self,
        caller: &Caller<T>,
        verifier: &U,
        auth: &UserToken,
    ) -> Result<Credential<T>, UserContextError>
    where
        U: Verify,
    {
        match auth {
            UserToken::ApiKey(api_key) => {
                async {
                    tracing::debug!("Attempt to authenticate");

                    let id = TypedUuid::from_untyped_uuid(Uuid::from_slice(api_key.id()).map_err(|err| {
                        tracing::info!(?err, slice = ?api_key.id(), "Failed to parse id from API key");
                        UserContextError::InvalidKey
                    })?);

                    let mut key = if caller.can(&VPermission::GetApiKey(id).into()) {
                        Ok(ApiKeyStore::list(
                            &*self.storage,
                            ApiKeyFilter {
                                id: Some(vec![id]),
                                expired: false,
                                deleted: false,
                                ..Default::default()
                            },
                            &ListPagination {
                                offset: 0,
                                limit: 1,
                            },
                        )
                        .await?)
                    } else {
                        tracing::error!("Calling user is not allowed to lookup user permissions");
                        Err(UserContextError::FailedToAuthenticate)
                    }?;

                    if let Some(key) = key.pop() {
                        if let Err(err) =
                            api_key.verify(verifier, key.key_signature.as_bytes())
                        {
                            tracing::debug!(?err, "Failed to verify api key");
                            Err(UserContextError::FailedToAuthenticate)
                        } else {
                            tracing::debug!("Verified caller key");
                            Ok(Credential {
                                user_id: key.user_id,
                                permissions: key
                                    .permission_boundary
                                    .map(BasePermissions::Restricted)
                                    .unwrap_or(BasePermissions::Full),
                                issuer: key.issuer,
                            })
                        }
                    } else {
                        tracing::debug!("Failed to find matching key");
                        Err(UserContextError::FailedToAuthenticate)
                    }
                }
                .instrument(info_span!("Test api key"))
                .await
            }
            UserToken::Session(jwt) => {
                // AuthnToken::Session can only be generated from a verified JWT
                let permissions = if jwt.claims.scp.iter().any(|s| s == "full") {
                    BasePermissions::Full
                } else {
                    BasePermissions::Restricted(<T as AsScope>::from_scope(jwt.claims.scp.iter())?)
                };

                // Verify that the access token is known, has not been revoked,
                // and was issued to the user that the token claims to be
                let token = AccessTokenStore::get(&*self.storage, &jwt.claims.jti, false)
                    .await?
                    .filter(|token| token.user_id == jwt.claims.sub)
                    .ok_or(UserContextError::InvalidToken)?;

                // A session is issued to its user when the user signs in.
                Ok(Credential {
                    user_id: token.user_id,
                    permissions,
                    issuer: Some(Principal::User(token.user_id)),
                })
            }
        }
    }

    #[instrument(name = "UserContext::get_user_permissions", skip_all, fields(user_id = ?user.id, groups = ?user.groups))]
    async fn get_user_permissions(
        &self,
        user: &ApiUser<T>,
        extensions: &ArcMap,
    ) -> Result<Permissions<T>, StoreError> {
        let mut group_permissions = self.get_user_group_permissions(user, extensions).await?;
        let mut permissions = user.permissions.clone();
        permissions.append(&mut group_permissions);

        Ok(permissions)
    }

    #[instrument(name = "UserContext::get_user_group_permissions", skip_all)]
    async fn get_user_group_permissions(
        &self,
        user: &ApiUser<T>,
        extensions: &ArcMap,
    ) -> Result<Permissions<T>, StoreError> {
        tracing::trace!("Expanding groups into permissions");

        let mut groups = AccessGroupStore::list(
            &*self.storage,
            AccessGroupFilter {
                id: Some(user.groups.iter().copied().collect()),
                ..Default::default()
            },
            &ListPagination::unlimited(),
        )
        .await?;

        groups.extend(
            self.preset_groups
                .iter()
                .filter(|group| user.groups.contains(&group.id))
                .cloned(),
        );

        tracing::trace!(?groups, "Found groups to map to permissions");

        let permissions = groups
            .into_iter()
            .fold(Permissions::new(), |mut aggregate, group| {
                let mut expanded = <T as PermissionStorage>::expand(&group.permissions, Some(user), Some(&user.permissions), extensions);

                tracing::trace!(group_id = ?group.id, group_name = ?group.name, permissions = ?expanded, "Transformed group into permission set");
                aggregate.append(&mut expanded);

                aggregate
            });

        Ok(permissions)
    }

    // API User Operations

    #[instrument(name = "UserContext::get_api_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn get_api_user(
        &self,
        caller: &Caller<T>,
        id: &TypedUuid<UserId>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        let mut info = self.get_stored_api_user(caller, id).await?;
        let extensions = self.get_extensions(&info.user).await;

        info.user.permissions = <T as PermissionStorage>::expand(
            &info.user.permissions,
            Some(&info.user),
            None,
            &extensions,
        );

        Ok(info)
    }

    /// Reads a user as it is (notably without expanding permissions).
    #[instrument(name = "UserContext::get_stored_api_user", skip_all, fields(caller = ?caller.principal))]
    async fn get_stored_api_user(
        &self,
        caller: &Caller<T>,
        id: &TypedUuid<UserId>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        if caller.can(&VPermission::GetApiUser(*id).into()) {
            ApiUserStore::get(&*self.storage, id, false)
                .await
                .optional()
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::list_api_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn list_api_user(
        &self,
        caller: &Caller<T>,
        filter: ApiUserFilter,
        pagination: &ListPagination,
    ) -> ResourceResult<Vec<ApiUserInfo<T>>, StoreError> {
        let mut users = ApiUserStore::list(&*self.storage, filter, pagination).await?;

        users.retain(|info| caller.can(&VPermission::GetApiUser(info.user.id).into()));

        Ok(users)
    }

    #[instrument(name = "UserContext::create_api_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn create_api_user(
        &self,
        caller: &Caller<T>,
        id: TypedUuid<UserId>,
        permissions: Permissions<T>,
        groups: Vec<AccessGroup<T>>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        let group_permissions: Permissions<T> = groups
            .iter()
            .flat_map(|g| g.permissions.iter().cloned())
            .collect();

        if caller.all(
            [
                VPermission::CreateApiUser.into(),
                VPermission::ManageGroupMembershipsAll.into(),
            ]
            .iter(),
        ) && caller.can_grant_all(&permissions)
            && caller.can_grant_all(&group_permissions)
        {
            let mut new_user = NewApiUser {
                id,
                permissions,
                groups: groups.into_iter().map(|g| g.id).collect(),
            };

            new_user.permissions = <T as PermissionStorage>::contract(&new_user.permissions);
            Ok(ApiUserStore::create(&*self.storage, new_user).await?)
        } else {
            resource_restricted()
        }
    }

    /// Adds permissions directly to a user. The caller must be able to manage the user's
    /// permissions and grant every new permission for any permissions to be added.
    #[instrument(name = "UserContext::add_permissions_to_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn add_permissions_to_user(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        new_permissions: Permissions<T>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        self.modify_api_user(
            caller,
            user_id,
            UserChange::AddPermissions {
                permissions: new_permissions,
            },
        )
        .await
    }

    /// Adds a permission directly to a user. The caller must be able to manage the user's
    /// permissions and grant the permission.
    #[instrument(name = "UserContext::add_permission_to_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn add_permission_to_user(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        permission: T,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        self.modify_api_user(
            caller,
            user_id,
            UserChange::AddPermissions {
                permissions: Permissions::from_iter([permission]),
            },
        )
        .await
    }

    /// Removes a permission held directly by a user. This does not affect permissions
    /// attributed through group memberships.
    #[instrument(name = "UserContext::remove_permission_from_user", skip_all, fields(caller = ?caller.principal))]
    pub async fn remove_permission_from_user(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        permission: &T,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        self.modify_api_user(caller, user_id, UserChange::RemovePermission { permission })
            .await
    }

    /// Adds a user to a group.
    #[instrument(name = "UserContext::add_user_to_group", skip_all, fields(caller = ?caller.principal))]
    pub async fn add_user_to_group(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        group: &AccessGroup<T>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        self.modify_api_user(caller, user_id, UserChange::JoinGroup(group))
            .await
    }

    /// Removes a user from a group.
    #[instrument(name = "UserContext::remove_user_from_group", skip_all, fields(caller = ?caller.principal))]
    pub async fn remove_user_from_group(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        group: &AccessGroup<T>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        self.modify_api_user(caller, user_id, UserChange::LeaveGroup(group))
            .await
    }

    /// Applies a change to a user's permissions and groups.
    #[instrument(name = "UserContext::modify_api_user", skip_all, fields(caller = ?caller.principal))]
    async fn modify_api_user(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        change: UserChange<'_, T>,
    ) -> ResourceResult<ApiUserInfo<T>, StoreError> {
        if Self::can_make_change(caller, user_id, &change) {
            let current = self.get_stored_api_user(caller, user_id).await?;
            let read_generation = current.user.generation;

            let mut update: NewApiUser<T> = current.user.into();
            update.permissions = update.permissions.expand_values();
            Self::apply_change(&mut update, change);
            update.permissions = <T as PermissionStorage>::contract(&update.permissions);

            match ApiUserStore::update(&*self.storage, update, read_generation).await? {
                Some(updated) => Ok(updated),
                None => {
                    tracing::info!(
                        ?user_id,
                        generation = read_generation,
                        "User was written by someone else since it was read"
                    );
                    resource_conflict()
                }
            }
        } else {
            resource_restricted()
        }
    }

    fn apply_change(update: &mut NewApiUser<T>, change: UserChange<T>) {
        match change {
            UserChange::AddPermissions { permissions, .. } => {
                for permission in permissions.expand_values().into_iter() {
                    tracing::info!(id = ?update.id, ?permission, "Adding permission to user");
                    update.permissions.insert(permission);
                }
            }
            UserChange::RemovePermission { permission, .. } => {
                tracing::info!(id = ?update.id, ?permission, "Removing permission from user");
                update.permissions = update.permissions.without(permission);
            }
            UserChange::JoinGroup(group) => {
                update.groups.insert(group.id);
            }
            UserChange::LeaveGroup(group) => {
                update.groups.retain(|id| id != &group.id);
            }
        }
    }

    /// Returns true if the caller can make this change to the user
    fn can_make_change(
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        change: &UserChange<T>,
    ) -> bool {
        match change {
            UserChange::AddPermissions { permissions } => {
                Self::can_manage_permissions(caller, user_id) && caller.can_grant_all(permissions)
            }
            UserChange::RemovePermission { permission } => {
                Self::can_manage_permissions(caller, user_id) && caller.can_grant(permission)
            }
            UserChange::JoinGroup(group) => Self::can_change_membership(caller, group, "add"),
            UserChange::LeaveGroup(group) => Self::can_change_membership(caller, group, "remove"),
        }
    }

    /// Returns true if the caller can change the permissions directly assigned to the user.
    fn can_manage_permissions(caller: &Caller<T>, user_id: &TypedUuid<UserId>) -> bool {
        caller.can(&VPermission::ManageApiUser(*user_id).into())
    }

    // TODO: This is evidence of a problem in our data model. Storing groups on the user model means
    // that we have to modify a user to assign a group. But what we actually care about are group
    // permissions. This is for a future larger refactoring of the data model.

    /// Returns true if the caller may add users to or remove users from the group.
    fn can_change_membership(caller: &Caller<T>, group: &AccessGroup<T>, action: &str) -> bool {
        let can_manage_membership =
            caller.can(&VPermission::ManageGroupMembership(group.id).into());
        let can_grant_permissions = caller.can_grant_all(&group.permissions);

        if !can_manage_membership || !can_grant_permissions {
            tracing::warn!(
                caller = ?caller.principal,
                group_id = ?group.id,
                group_name = ?group.name,
                action,
                can_manage_membership,
                can_grant_permissions,
                "Caller is not permitted to change membership of group"
            );
        }

        can_manage_membership && can_grant_permissions
    }

    #[instrument(name = "UserContext::create_api_user_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn create_api_user_token(
        &self,
        caller: &Caller<T>,
        request: ApiKeyRequest<T>,
    ) -> ResourceResult<ApiKey<T>, UserContextError> {
        let can_create = caller.can(&VPermission::CreateApiKey(request.user_id).into());

        let authorized = match &request.permission_boundary {
            // If we are issuing a new key with a boundary, then any caller
            // that can cover the permissions in that boundary as well as the
            // CreateApiKey(_) requirement is authorized
            Some(boundary) => can_create && caller.can_grant_all(boundary),
            // If we are issuing a new key without a boundary then the key will
            // contain the current and future permissions of the given user.
            // Therefore by definition the only caller that can guarntee to
            // satisfy this is the caller themselves and only when their
            // session is unbound.
            None => {
                can_create
                    && caller.is(&request.user_id)
                    && caller.holds_owner_issued_credential()
                    && caller.get::<UnboundedCredential>().is_some()
            }
        };

        // The new key records the issuer of the credential that created it
        // rather than the principal of the caller. This ensures that a caller
        // can not construct a key with a different issuer via a chain of
        // key creations.
        let issuer = caller.get::<CredentialIssuer>().map(|issuer| issuer.0);

        if authorized {
            Ok(ApiKeyStore::upsert(
                &*self.storage,
                NewApiKey {
                    id: request.id,
                    user_id: request.user_id,
                    key_signature: request.key_signature,
                    permission_boundary: request.permission_boundary,
                    expires_at: request.expires_at,
                    issuer,
                },
            )
            .await?)
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::get_api_user_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn get_api_user_token(
        &self,
        caller: &Caller<T>,
        api_key_id: &TypedUuid<ApiKeyId>,
    ) -> ResourceResult<ApiKey<T>, StoreError> {
        if caller.can(&VPermission::GetApiKey(*api_key_id).into()) {
            ApiKeyStore::get(&*self.storage, api_key_id, false)
                .await
                .optional()
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::get_api_user_tokens", skip_all, fields(caller = ?caller.principal))]
    pub async fn get_api_user_tokens(
        &self,
        caller: &Caller<T>,
        api_user_id: &TypedUuid<UserId>,
        pagination: &ListPagination,
    ) -> ResourceResult<Vec<ApiKey<T>>, StoreError> {
        let mut tokens = ApiKeyStore::list(
            &*self.storage,
            ApiKeyFilter {
                api_user_id: Some(vec![*api_user_id]),
                expired: true,
                deleted: false,
                ..Default::default()
            },
            pagination,
        )
        .await?;

        tokens.retain(|token| caller.can(&VPermission::GetApiKey(token.id).into()));

        Ok(tokens)
    }

    #[instrument(name = "UserContext::set_api_user_contact_email", skip_all, fields(caller = ?caller.principal))]
    pub async fn set_api_user_contact_email(
        &self,
        caller: &Caller<T>,
        user_id: TypedUuid<UserId>,
        email: &str,
    ) -> ResourceResult<ApiUserContactEmail, StoreError> {
        if caller.can(&VPermission::ManageApiUser(user_id).into()) {
            let user = self.get_api_user(caller, &user_id).await?;

            if user.owns_email(email) {
                Ok(ApiUserContactEmailStore::upsert(
                    &*self.storage,
                    NewApiUserContactEmail {
                        id: user
                            .email
                            .map(|email| email.id)
                            .unwrap_or_else(TypedUuid::new_v4),
                        user_id,
                        email: email.to_string(),
                    },
                )
                .await?)
            } else {
                resource_restricted()
            }
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::get_api_user_provider", skip_all, fields(caller = ?caller.principal))]
    pub async fn get_api_user_provider(
        &self,
        caller: &Caller<T>,
        user_id: &TypedUuid<UserId>,
        provider_id: &TypedUuid<UserProviderId>,
    ) -> ResourceResult<ApiUserProvider, StoreError> {
        if caller.can(&VPermission::GetApiUser(*user_id).into()) {
            let provider = ApiUserProviderStore::get(&*self.storage, provider_id, false)
                .await
                .optional()?;

            // Ensure that the requested provider belongs to the user
            if provider.user_id == *user_id {
                Ok(provider)
            } else {
                resource_not_found()
            }
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::list_api_user_provider", skip_all, fields(caller = ?caller.principal))]
    pub async fn list_api_user_provider(
        &self,
        caller: &Caller<T>,
        filter: ApiUserProviderFilter,
        pagination: &ListPagination,
    ) -> ResourceResult<Vec<ApiUserProvider>, StoreError> {
        let mut providers = ApiUserProviderStore::list(&*self.storage, filter, pagination).await?;

        providers.retain(|provider| caller.can(&VPermission::GetApiUser(provider.user_id).into()));

        Ok(providers)
    }

    #[instrument(name = "UserContext::update_api_user_provider", skip_all, fields(caller = ?caller.principal))]
    pub async fn update_api_user_provider(
        &self,
        caller: &Caller<T>,
        api_user_provider: NewApiUserProvider,
    ) -> ResourceResult<ApiUserProvider, StoreError> {
        if caller.can(&VPermission::ManageApiUser(api_user_provider.user_id).into()) {
            Ok(ApiUserProviderStore::upsert(&*self.storage, api_user_provider).await?)
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::delete_api_user_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn delete_api_user_token(
        &self,
        caller: &Caller<T>,
        id: &TypedUuid<ApiKeyId>,
    ) -> ResourceResult<ApiKey<T>, UserContextError> {
        if caller.can(&VPermission::ManageApiKey(*id).into()) {
            Ok(ApiKeyStore::delete(&*self.storage, id).await.optional()?)
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::create_access_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn create_access_token(
        &self,
        caller: &Caller<T>,
        access_token: NewAccessToken,
    ) -> ResourceResult<AccessToken, UserContextError> {
        if caller.can(&VPermission::CreateAccessToken.into()) {
            Ok(AccessTokenStore::upsert(&*self.storage, access_token).await?)
        } else {
            resource_restricted()
        }
    }

    #[instrument(name = "UserContext::register_access_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn register_access_token(
        &self,
        caller: &Caller<T>,
        signer: &JwtSigner,
        api_user: &TypedUuid<UserId>,
        claims: &UserClaims,
    ) -> ResourceResult<RegisteredAccessToken, UserContextError> {
        let token = self
            .create_access_token(
                caller,
                NewAccessToken {
                    id: claims.jti,
                    user_id: *api_user,
                    revoked_at: None,
                },
            )
            .await?;

        let signed = signer
            .sign(&claims)
            .await
            .map_err(|err| ResourceError::InternalError(UserContextError::Jwt(err)))?;
        Ok(RegisteredAccessToken {
            access_token: token,
            signed_token: signed,
            expires_in: claims.exp - Utc::now().timestamp(),
        })
    }
}

#[cfg(test)]
mod tests {
    //! Tests for the authorization checks in [`UserContext::create_api_user_token`].
    //!
    //! - Every explicit boundary must contain only permissions the caller can
    //!   grant, regardless of who the token is for.
    //! - A boundary-less key (which holds every permission of its user) may
    //!   only be created for oneself, through a credential that has no
    //!   boundary and that the user issued.
    //! - `CreateApiKey` authority for the target is always required.
    //! - A new key records the issuer of the credential that created it.

    use std::{collections::HashMap, sync::Arc};

    use chrono::{TimeDelta, Utc};
    use newtype_uuid::TypedUuid;
    use v_model::{
        ApiKey, UserId,
        permissions::{Caller, Permissions, Principal},
        storage::MockApiKeyStore,
    };

    use crate::{context::test_mocks::MockStorage, permissions::VPermission};

    use super::{ApiKeyRequest, CredentialIssuer, UnboundedCredential, UserContext};

    /// Build a `UserContext` whose token store echoes back whatever key is
    /// upserted, so tests can observe the persisted `permission_boundary`.
    fn user_context_with_token_store() -> UserContext<VPermission> {
        let mut token_store = MockApiKeyStore::new();
        token_store.expect_upsert().returning(move |key| {
            Ok(ApiKey {
                id: TypedUuid::new_v4(),
                user_id: key.user_id,
                key_signature: key.key_signature,
                permission_boundary: key.permission_boundary,
                expires_at: key.expires_at,
                issuer: key.issuer,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
            })
        });

        let mut storage = MockStorage::new();
        storage.api_user_token_store = Some(Arc::new(token_store));

        UserContext::new(Arc::new(storage))
    }

    /// Build a caller whose bounded credential was issued by the caller itself.
    fn make_caller(id: TypedUuid<UserId>, permissions: Vec<VPermission>) -> Caller<VPermission> {
        let mut caller = Caller {
            principal: Principal::User(id),
            permissions: permissions.into(),
            extensions: HashMap::default(),
        };
        caller.insert(CredentialIssuer(Principal::User(id)));
        caller
    }

    fn make_key(
        user_id: TypedUuid<UserId>,
        permission_boundary: Option<Permissions<VPermission>>,
    ) -> ApiKeyRequest<VPermission> {
        ApiKeyRequest {
            id: TypedUuid::new_v4(),
            user_id,
            key_signature: "key-signature".to_string(),
            permission_boundary,
            expires_at: Utc::now() + TimeDelta::try_days(1).unwrap(),
        }
    }

    /// A caller delegated only `CreateApiKey(target)` (and not the target's own
    /// permissions) must NOT be able to mint a boundary-less key for another
    /// user. A boundary-less key resolves to `BasePermissions::Full` at
    /// authentication, so this would grant the target's full permission set.
    #[tokio::test]
    async fn boundaryless_token_for_other_user_is_rejected() {
        let ctx = user_context_with_token_store();
        let target_id = TypedUuid::new_v4();

        let attacker = make_caller(
            TypedUuid::new_v4(),
            vec![VPermission::CreateApiKey(target_id)],
        );
        // Far-future expiry, boundary-less => Full permissions of the target.
        let mut token = make_key(target_id, None);
        token.expires_at = Utc::now() + TimeDelta::try_days(3650).unwrap();

        let result = ctx.create_api_user_token(&attacker, token).await;

        assert!(
            result.is_err(),
            "privilege escalation: a caller who cannot grant the target user's permissions minted \
             a boundary-less (BasePermissions::Full) key for them; persisted boundary = {:?}",
            result.map(|k| k.permission_boundary),
        );
    }

    /// A caller must not place a permission they cannot grant into a key's
    /// boundary, even when creating a token for another user.
    #[tokio::test]
    async fn ungrantable_boundary_for_other_user_is_rejected() {
        let ctx = user_context_with_token_store();
        let target_id = TypedUuid::new_v4();

        let attacker = make_caller(
            TypedUuid::new_v4(),
            vec![VPermission::CreateApiKey(target_id)],
        );
        let token = make_key(target_id, Some(vec![VPermission::ManageApiUsersAll].into()));

        let result = ctx.create_api_user_token(&attacker, token).await;

        assert!(
            result.is_err(),
            "caller was able to grant a permission (ManageApiUsersAll) they do not hold",
        );
    }

    /// The grant check applies even when creating a token for oneself: an
    /// explicit boundary must still contain only permissions the caller can
    /// grant. Only a *boundary-less* self-token is exempt from the grant check.
    #[tokio::test]
    async fn ungrantable_boundary_for_self_is_rejected() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        let caller = make_caller(self_id, vec![VPermission::CreateApiKey(self_id)]);
        let token = make_key(self_id, Some(vec![VPermission::ManageApiUsersAll].into()));

        let result = ctx.create_api_user_token(&caller, token).await;

        assert!(
            result.is_err(),
            "caller escalated by granting themselves ManageApiUsersAll (which they do not hold) \
             via a self-token boundary",
        );
    }

    /// `CreateApiKey` authority for the target is always required — even for a
    /// boundary-less token for oneself.
    #[tokio::test]
    async fn missing_create_permission_is_rejected() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        // No CreateApiKey permission at all.
        let caller = make_caller(self_id, vec![]);
        let token = make_key(self_id, None);

        let result = ctx.create_api_user_token(&caller, token).await;

        assert!(
            result.is_err(),
            "a token was created without CreateApiKey authority for the target",
        );
    }

    /// A user may mint an unbounded token for themselves through an unbounded
    /// credential that they issued. The key records the user as its issuer.
    #[tokio::test]
    async fn boundaryless_self_token_is_allowed() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        let mut caller = make_caller(self_id, vec![VPermission::CreateApiKey(self_id)]);
        caller.insert(UnboundedCredential);
        let token = make_key(self_id, None);

        let key = ctx
            .create_api_user_token(&caller, token)
            .await
            .expect("a user should be able to create a boundary-less token for themselves");

        assert_eq!(
            key.permission_boundary, None,
            "self-service token should be persisted boundary-less",
        );
        assert_eq!(key.issuer, Some(Principal::User(self_id)));
    }

    /// A bounded credential must not mint an unbounded token, even for its own
    /// user and even when its boundary covers every permission the user holds
    /// today. The unbounded key would also carry any permission the user is
    /// granted later.
    #[tokio::test]
    async fn boundaryless_self_token_from_bounded_credential_is_rejected() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        let bounded = make_caller(
            self_id,
            vec![
                VPermission::CreateApiKey(self_id),
                VPermission::GetApiUser(self_id),
                VPermission::ManageApiUsersAll,
            ],
        );
        let result = ctx
            .create_api_user_token(&bounded, make_key(self_id, None))
            .await;

        assert!(
            result.is_err(),
            "a bounded credential minted an unbounded key; persisted boundary = {:?}",
            result.map(|k| k.permission_boundary),
        );
    }

    /// A caller may create a bounded token for another user as long as they can
    /// grant every permission in the boundary.
    #[tokio::test]
    async fn grantable_boundary_for_other_user_is_allowed() {
        let ctx = user_context_with_token_store();
        let target_id = TypedUuid::new_v4();

        let caller = make_caller(
            TypedUuid::new_v4(),
            vec![
                VPermission::CreateApiKey(target_id),
                VPermission::GetApiUser(target_id),
            ],
        );
        let boundary: Permissions<VPermission> = vec![VPermission::GetApiUser(target_id)].into();
        let token = make_key(target_id, Some(boundary.clone()));

        let key = ctx
            .create_api_user_token(&caller, token)
            .await
            .expect("a bounded, grantable token for another user should be allowed");

        assert_eq!(
            key.permission_boundary,
            Some(boundary),
            "the persisted boundary should match the requested, grantable boundary",
        );
        assert_eq!(key.issuer, Some(caller.principal));
    }

    /// An unbounded credential of a user that another principal issued must
    /// not mint an unbounded token for that user.
    #[tokio::test]
    async fn boundaryless_self_token_from_credential_issued_by_another_is_rejected() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        let mut delegated = make_caller(self_id, vec![VPermission::CreateApiKey(self_id)]);
        delegated.insert(UnboundedCredential);
        delegated.insert(CredentialIssuer(Principal::User(TypedUuid::new_v4())));

        let result = ctx
            .create_api_user_token(&delegated, make_key(self_id, None))
            .await;

        assert!(
            result.is_err(),
            "a delegated credential minted an unbounded key; persisted key = {:?}",
            result,
        );
    }

    /// An unbounded credential with no recorded issuer must not mint an
    /// unbounded token.
    #[tokio::test]
    async fn boundaryless_self_token_from_credential_without_issuer_is_rejected() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();

        let mut legacy = Caller {
            principal: Principal::User(self_id),
            permissions: vec![VPermission::CreateApiKey(self_id)].into(),
            extensions: HashMap::default(),
        };
        legacy.insert(UnboundedCredential);

        let result = ctx
            .create_api_user_token(&legacy, make_key(self_id, None))
            .await;

        assert!(
            result.is_err(),
            "a credential without an issuer minted an unbounded key; persisted key = {:?}",
            result,
        );
    }

    /// A key created through a credential that another principal issued
    /// records that principal as its issuer rather than the key's user.
    #[tokio::test]
    async fn key_created_through_delegated_credential_records_the_delegate() {
        let ctx = user_context_with_token_store();
        let self_id = TypedUuid::new_v4();
        let delegate = Principal::User(TypedUuid::new_v4());

        let mut delegated = make_caller(
            self_id,
            vec![
                VPermission::CreateApiKey(self_id),
                VPermission::GetApiUser(self_id),
            ],
        );
        delegated.insert(CredentialIssuer(delegate));
        let boundary: Permissions<VPermission> = vec![VPermission::GetApiUser(self_id)].into();
        let key = ctx
            .create_api_user_token(&delegated, make_key(self_id, Some(boundary)))
            .await
            .expect("a delegated credential should be able to create a grantable bounded key");

        assert_eq!(key.issuer, Some(delegate));
    }
}
