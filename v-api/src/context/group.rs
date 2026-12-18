// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{DateTime, Utc};
use newtype_uuid::TypedUuid;
use schemars::JsonSchema;
use serde::Serialize;
use std::sync::Arc;
use v_model::{
    AccessGroup, AccessGroupId, Mapper, MapperId, NewAccessGroup,
    permissions::{Caller, PermissionStorage, Permissions, Principal},
    storage::{AccessGroupFilter, AccessGroupStore, ListPagination, StoreError},
};

use crate::{
    VApiStorage,
    permissions::{VAppPermission, VPermission},
    response::{OptionalResource, ResourceResult, resource_conflict, resource_restricted},
};

#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GroupMembershipGrant {
    /// Existing users with the email were added to the group
    Added,
    /// No user has the email yet. The invite adds the first user to log in with it.
    Invited { invite: GroupInvite },
}

/// A pending invite to a group, accepted by the first user to log in with its email
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct GroupInvite {
    pub id: TypedUuid<MapperId>,
    pub group_id: TypedUuid<AccessGroupId>,
    pub email: String,
    /// The caller that created the invite, where it was recorded
    pub created_by: Option<Principal>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl GroupInvite {
    /// None for a mapper that is not an invite
    pub(crate) fn from_mapper(mapper: Mapper, created_by: Option<Principal>) -> Option<Self> {
        let email = mapper.rule.get("email")?.as_str()?.to_string();
        Some(Self {
            id: mapper.id,
            group_id: mapper.group_id?,
            email,
            created_by,
            created_at: mapper.created_at,
            expires_at: mapper.expires_at,
        })
    }
}

/// A change to a stored group. Each kind of change carries what is needed to check the caller's
/// authority to make it.
enum GroupChange<'a, T> {
    AddPermission(T),
    RemovePermission(&'a T),
}

#[derive(Clone)]
pub struct GroupContext<T> {
    storage: Arc<dyn VApiStorage<T>>,
    preset_groups: Arc<Vec<AccessGroup<T>>>,
}

impl<T> GroupContext<T>
where
    T: VAppPermission,
{
    pub fn new(storage: Arc<dyn VApiStorage<T>>) -> Self {
        Self {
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

    pub fn preset_groups(&self) -> &[AccessGroup<T>] {
        &self.preset_groups
    }

    pub fn is_preset(&self, id: &TypedUuid<AccessGroupId>) -> bool {
        self.preset_groups.iter().any(|group| &group.id == id)
    }

    fn preset_matches_filter(group: &AccessGroup<T>, filter: &AccessGroupFilter) -> bool {
        filter
            .id
            .as_ref()
            .map(|ids| ids.contains(&group.id))
            .unwrap_or(true)
            && filter
                .name
                .as_ref()
                .map(|names| names.contains(&group.name))
                .unwrap_or(true)
    }

    pub async fn get_group(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        if caller.can(&VPermission::GetGroup(*group_id).into()) {
            if let Some(group) = self
                .preset_groups
                .iter()
                .find(|group| &group.id == group_id)
            {
                return Ok(group.clone());
            }

            AccessGroupStore::get(&*self.storage, group_id, false)
                .await
                .optional()
        } else {
            resource_restricted()
        }
    }

    pub async fn list_groups(
        &self,
        caller: &Caller<T>,
        filter: AccessGroupFilter,
    ) -> ResourceResult<Vec<AccessGroup<T>>, StoreError> {
        let presets = self
            .preset_groups
            .iter()
            .filter(|group| Self::preset_matches_filter(group, &filter))
            .cloned()
            .collect::<Vec<_>>();

        let mut groups =
            AccessGroupStore::list(&*self.storage, filter, &ListPagination::unlimited()).await?;
        groups.extend(presets);
        groups.retain(|group| caller.can(&VPermission::GetGroup(group.id).into()));

        Ok(groups)
    }

    pub async fn create_group(
        &self,
        caller: &Caller<T>,
        group: NewAccessGroup<T>,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        if self.is_preset(&group.id)
            || self
                .preset_groups
                .iter()
                .any(|preset| preset.name == group.name)
        {
            return resource_conflict();
        }

        if caller.can(&VPermission::CreateGroup.into()) && caller.can_grant_all(&group.permissions)
        {
            Ok(AccessGroupStore::upsert(&*self.storage, &group).await?)
        } else {
            resource_restricted()
        }
    }

    /// Adds a permission to a group.
    pub async fn add_permission_to_group(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        permission: T,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        self.modify_group(caller, group_id, GroupChange::AddPermission(permission))
            .await
    }

    /// Removes a permission from a group.
    pub async fn remove_permission_from_group(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        permission: &T,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        self.modify_group(caller, group_id, GroupChange::RemovePermission(permission))
            .await
    }

    /// Applies a change to a stored group.
    async fn modify_group(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        change: GroupChange<'_, T>,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        if self.is_preset(group_id) {
            resource_conflict()
        } else if Self::can_make_change(caller, group_id, &change) {
            let current = self.get_group(caller, group_id).await?;

            let mut update = NewAccessGroup {
                id: current.id,
                name: current.name,
                permissions: current.permissions.expand_values(),
            };
            Self::apply_change(&mut update, change);
            update.permissions = <T as PermissionStorage>::contract(&update.permissions);

            match AccessGroupStore::update(&*self.storage, &update, current.generation).await? {
                Some(updated) => Ok(updated),
                None => {
                    tracing::info!(
                        ?group_id,
                        generation = current.generation,
                        "Group was written by someone else since it was read"
                    );
                    resource_conflict()
                }
            }
        } else {
            resource_restricted()
        }
    }

    /// Returns true if the caller has the authority to make the change to the group
    fn can_make_change(
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        change: &GroupChange<T>,
    ) -> bool {
        let permission = match change {
            GroupChange::AddPermission(permission) => permission,
            GroupChange::RemovePermission(permission) => *permission,
        };

        caller.can(&VPermission::ManageGroup(*group_id).into()) && caller.can_grant(permission)
    }

    fn apply_change(update: &mut NewAccessGroup<T>, change: GroupChange<T>) {
        match change {
            GroupChange::AddPermission(permission) => {
                for value in Permissions::from_iter([permission])
                    .expand_values()
                    .into_iter()
                {
                    update.permissions.insert(value);
                }
            }
            GroupChange::RemovePermission(permission) => {
                update.permissions = update.permissions.without(permission);
            }
        }
    }

    pub async fn delete_group(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> ResourceResult<AccessGroup<T>, StoreError> {
        if self.is_preset(group_id) {
            return resource_conflict();
        }

        if caller.can(&VPermission::ManageGroup(*group_id).into()) {
            AccessGroupStore::delete(&*self.storage, group_id)
                .await
                .optional()
        } else {
            resource_restricted()
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use newtype_uuid::{GenericUuid, TypedUuid};
    use std::{
        collections::BTreeSet,
        sync::{Arc, Mutex},
    };
    use uuid::Uuid;
    use v_model::{
        AccessGroup, AccessGroupSource, NewAccessGroup,
        permissions::{Caller, Permissions, Principal},
        storage::{AccessGroupFilter, MockAccessGroupStore},
    };

    use crate::{
        context::test_mocks::MockStorage, permissions::VPermission, response::ResourceError,
    };

    use super::GroupContext;

    fn preset_group(name: &str) -> AccessGroup<VPermission> {
        AccessGroup {
            id: TypedUuid::from_untyped_uuid(Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes())),
            name: name.to_string(),
            permissions: vec![VPermission::CreateGroup].into(),
            source: AccessGroupSource::Preset,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        }
    }

    fn dynamic_group(name: &str) -> AccessGroup<VPermission> {
        AccessGroup {
            id: TypedUuid::new_v4(),
            name: name.to_string(),
            permissions: Permissions::new(),
            source: AccessGroupSource::Dynamic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        }
    }

    /// A context whose backing store holds the supplied groups, and that has been configured
    /// with a single preset group named "admins".
    fn ctx_with_preset(stored: Vec<AccessGroup<VPermission>>) -> GroupContext<VPermission> {
        let mut group_store = MockAccessGroupStore::new();
        group_store
            .expect_list()
            .returning(move |_, _| Ok(stored.clone()));

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(group_store));

        let mut ctx = GroupContext::new(Arc::new(storage));
        ctx.set_preset_groups(vec![preset_group("admins")]);
        ctx
    }

    fn admin_caller() -> Caller<VPermission> {
        Caller {
            principal: Principal::User(TypedUuid::new_v4()),
            permissions: vec![
                VPermission::GetGroupsAll,
                VPermission::CreateGroup,
                VPermission::ManageGroupsAll,
            ]
            .into(),
            extensions: Default::default(),
        }
    }

    #[tokio::test]
    async fn lists_preset_groups_alongside_stored_groups() {
        let ctx = ctx_with_preset(vec![dynamic_group("customers")]);
        let groups = ctx
            .list_groups(&admin_caller(), AccessGroupFilter::default())
            .await
            .unwrap();

        let names = groups
            .iter()
            .map(|group| group.name.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(names, BTreeSet::from(["customers", "admins"]));
    }

    /// Callers use id filtered lists to resolve the groups a user has been mapped into. A
    /// preset group that does not match the filter must not be returned, otherwise every
    /// preset group would be granted to every user.
    #[tokio::test]
    async fn filters_preset_groups_by_id() {
        let ctx = ctx_with_preset(vec![]);
        let groups = ctx
            .list_groups(
                &admin_caller(),
                AccessGroupFilter {
                    id: Some(vec![TypedUuid::new_v4()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert!(
            groups.is_empty(),
            "Preset group was returned for a filter that does not include it: {:?}",
            groups.iter().map(|group| &group.name).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn returns_preset_group_by_id() {
        let ctx = ctx_with_preset(vec![]);
        let group = ctx
            .get_group(&admin_caller(), &preset_group("admins").id)
            .await
            .unwrap();

        assert_eq!(group.name, "admins");
        assert_eq!(group.source, AccessGroupSource::Preset);
    }

    #[tokio::test]
    async fn preset_groups_can_not_be_updated_or_deleted() {
        let ctx = ctx_with_preset(vec![]);
        let preset = preset_group("admins");

        let add = ctx
            .add_permission_to_group(&admin_caller(), &preset.id, VPermission::CreateGroup)
            .await;
        assert!(matches!(add, Err(ResourceError::Conflict)));

        let remove = ctx
            .remove_permission_from_group(&admin_caller(), &preset.id, &VPermission::CreateGroup)
            .await;
        assert!(matches!(remove, Err(ResourceError::Conflict)));

        let delete = ctx.delete_group(&admin_caller(), &preset.id).await;
        assert!(matches!(delete, Err(ResourceError::Conflict)));
    }

    /// Mappers resolve group names, so a dynamic group must not be able to shadow the name
    /// of a preset group.
    #[tokio::test]
    async fn dynamic_group_can_not_reuse_preset_name() {
        let ctx = ctx_with_preset(vec![]);
        let create = ctx
            .create_group(
                &admin_caller(),
                NewAccessGroup {
                    id: TypedUuid::new_v4(),
                    name: "admins".to_string(),
                    permissions: Permissions::new(),
                },
            )
            .await;

        assert!(matches!(create, Err(ResourceError::Conflict)));
    }

    /// The permissions written by each successful group change
    type GroupWrites = Arc<Mutex<Vec<Permissions<VPermission>>>>;

    /// A context holding one stored group with the supplied permissions. Every write succeeds
    /// and the written permissions are recorded.
    fn ctx_with_group(
        permissions: Permissions<VPermission>,
    ) -> (
        GroupContext<VPermission>,
        AccessGroup<VPermission>,
        GroupWrites,
    ) {
        let group = AccessGroup {
            permissions,
            ..dynamic_group("engineering")
        };
        let writes: GroupWrites = Arc::new(Mutex::new(vec![]));

        let mut group_store = MockAccessGroupStore::new();
        let stored = group.clone();
        group_store
            .expect_get()
            .returning(move |_, _| Ok(Some(stored.clone())));
        let recorder = writes.clone();
        let template = group.clone();
        group_store.expect_update().returning(move |update, _| {
            recorder.lock().unwrap().push(update.permissions.clone());
            Ok(Some(AccessGroup {
                name: update.name.clone(),
                permissions: update.permissions.clone(),
                ..template.clone()
            }))
        });

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(group_store));

        (GroupContext::new(Arc::new(storage)), group, writes)
    }

    fn caller_with(permissions: Vec<VPermission>) -> Caller<VPermission> {
        Caller {
            principal: Principal::User(TypedUuid::new_v4()),
            permissions: permissions.into(),
            extensions: Default::default(),
        }
    }

    /// Every member receives a group's permissions, so adding one requires managing the group
    /// and being able to grant the permission
    #[tokio::test]
    async fn adding_a_group_permission_requires_grant() {
        let (ctx, group, writes) = ctx_with_group(Permissions::new());

        let cannot_grant = caller_with(vec![VPermission::ManageGroup(group.id)]);
        let refused = ctx
            .add_permission_to_group(&cannot_grant, &group.id, VPermission::CreateGroupMappersAll)
            .await;
        assert!(matches!(refused, Err(ResourceError::Restricted)));
        assert!(writes.lock().unwrap().is_empty());

        let can_grant = caller_with(vec![
            VPermission::GetGroup(group.id),
            VPermission::ManageGroup(group.id),
            VPermission::CreateGroupMappersAll,
        ]);
        let updated = ctx
            .add_permission_to_group(&can_grant, &group.id, VPermission::CreateGroupMappersAll)
            .await
            .unwrap();
        assert!(updated.permissions.can(&VPermission::CreateGroupMappersAll));
    }

    /// Removing a group permission requires being able to grant it, so the group's members never
    /// lose permissions outside of the caller's authority
    #[tokio::test]
    async fn removing_a_group_permission_requires_grant() {
        let (ctx, group, writes) = ctx_with_group(
            vec![VPermission::CreateGroupMappersAll, VPermission::CreateGroup].into(),
        );

        let cannot_grant = caller_with(vec![VPermission::ManageGroup(group.id)]);
        let refused = ctx
            .remove_permission_from_group(
                &cannot_grant,
                &group.id,
                &VPermission::CreateGroupMappersAll,
            )
            .await;
        assert!(matches!(refused, Err(ResourceError::Restricted)));
        assert!(writes.lock().unwrap().is_empty());

        let can_grant = caller_with(vec![
            VPermission::GetGroup(group.id),
            VPermission::ManageGroup(group.id),
            VPermission::CreateGroupMappersAll,
        ]);
        let updated = ctx
            .remove_permission_from_group(
                &can_grant,
                &group.id,
                &VPermission::CreateGroupMappersAll,
            )
            .await
            .unwrap();
        assert!(!updated.permissions.can(&VPermission::CreateGroupMappersAll));
        assert!(updated.permissions.can(&VPermission::CreateGroup));
    }

    /// A write against a generation that has moved on is refused as a conflict after a single
    /// attempt, and is never retried
    #[tokio::test]
    async fn a_stale_group_write_is_a_conflict() {
        let group = dynamic_group("engineering");
        let stored = group.clone();

        let mut group_store = MockAccessGroupStore::new();
        group_store
            .expect_get()
            .times(1)
            .returning(move |_, _| Ok(Some(stored.clone())));
        group_store
            .expect_update()
            .times(1)
            .returning(|_, _| Ok(None));

        let mut storage = MockStorage::new();
        storage.access_group_store = Some(Arc::new(group_store));
        let ctx = GroupContext::new(Arc::new(storage));

        let manager = caller_with(vec![
            VPermission::GetGroup(group.id),
            VPermission::ManageGroup(group.id),
            VPermission::CreateGroupMappersAll,
        ]);
        let conflict = ctx
            .add_permission_to_group(&manager, &group.id, VPermission::CreateGroupMappersAll)
            .await;
        assert!(matches!(conflict, Err(ResourceError::Conflict)));
    }
}

#[cfg(test)]
mod grant_tests {
    use chrono::{TimeDelta, Utc};
    use newtype_uuid::TypedUuid;
    use std::{collections::BTreeSet, sync::Arc};
    use v_model::{
        AccessGroup, AccessGroupSource, ApiUser, ApiUserInfo, ApiUserProvider, Mapper, MapperEvent,
        MapperSource, NewMapper, Permissions, UserId,
        permissions::{Caller, Principal},
        schema_ext::{MapperEventKind, MapperKind},
        storage::{
            MockAccessGroupStore, MockApiUserProviderStore, MockApiUserStore, MockMapperEventStore,
            MockMapperStore,
        },
    };

    use super::GroupMembershipGrant;
    use crate::{
        context::test_mocks::{MockStorage, mock_context, recording_event_store},
        permissions::VPermission,
        response::ResourceError,
    };

    fn group(permissions: Vec<VPermission>) -> AccessGroup<VPermission> {
        AccessGroup {
            id: TypedUuid::new_v4(),
            name: "friends".to_string(),
            permissions: permissions.into(),
            source: AccessGroupSource::Dynamic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        }
    }

    fn manager(group: &AccessGroup<VPermission>) -> Caller<VPermission> {
        Permissions::from(vec![
            VPermission::GetGroup(group.id),
            VPermission::ManageGroupMembership(group.id),
        ])
        .into()
    }

    fn provider(user_id: TypedUuid<UserId>) -> ApiUserProvider {
        ApiUserProvider {
            id: TypedUuid::new_v4(),
            user_id,
            provider: "google".to_string(),
            provider_id: "1".to_string(),
            emails: vec!["user@example.com".to_string()],
            display_names: vec![],
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        }
    }

    fn user(
        id: TypedUuid<UserId>,
        groups: BTreeSet<TypedUuid<v_model::AccessGroupId>>,
    ) -> ApiUserInfo<VPermission> {
        ApiUserInfo {
            user: ApiUser {
                id,
                permissions: Permissions::new(),
                groups,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
                generation: 0,
            },
            email: None,
            providers: vec![],
        }
    }

    fn stored_mapper(new: &NewMapper) -> Mapper {
        Mapper {
            id: new.id,
            name: new.name.clone(),
            rule: new.rule.clone(),
            activations: new.activations,
            max_activations: new.max_activations,
            expires_at: new.expires_at,
            kind: new.kind,
            group_id: new.group_id,
            source: MapperSource::Dynamic,
            depleted_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        }
    }

    /// Storage holding `group`, the given providers, and active mappers. Stores left as None
    /// panic when used.
    fn storage(
        group: &AccessGroup<VPermission>,
        providers: Option<Vec<ApiUserProvider>>,
        mappers: Option<Vec<Mapper>>,
    ) -> MockStorage {
        let mut storage = MockStorage::new();

        let stored = group.clone();
        let mut group_store = MockAccessGroupStore::new();
        group_store
            .expect_get()
            .returning(move |_, _| Ok(Some(stored.clone())));
        storage.access_group_store = Some(Arc::new(group_store));

        if let Some(providers) = providers {
            let mut provider_store = MockApiUserProviderStore::new();
            provider_store
                .expect_list()
                .returning(move |_, _| Ok(providers.clone()));
            storage.api_user_provider_store = Some(Arc::new(provider_store));
        }

        if let Some(mappers) = mappers {
            let mut mapper_store = MockMapperStore::new();
            mapper_store
                .expect_list()
                .returning(move |_, _| Ok(mappers.clone()));
            mapper_store
                .expect_upsert()
                .returning(|new| Ok(stored_mapper(new)));
            storage.mapper_store = Some(Arc::new(mapper_store));
            storage.mapper_event_store = Some(Arc::new(recording_event_store()));
        }

        storage
    }

    #[tokio::test]
    async fn existing_user_is_added_to_group() {
        let group = group(vec![]);
        let user_id = TypedUuid::new_v4();

        let mut storage = storage(&group, None, None);
        let mut provider_store = MockApiUserProviderStore::new();
        provider_store
            .expect_list()
            .withf(|filter, _| {
                filter.email == Some(vec!["user@example.com".to_string()])
                    && filter.provider.is_none()
            })
            .returning(move |_, _| Ok(vec![provider(user_id)]));
        storage.api_user_provider_store = Some(Arc::new(provider_store));

        let mut user_store = MockApiUserStore::new();
        user_store
            .expect_get()
            .returning(move |id, _| Ok(Some(user(*id, BTreeSet::new()))));
        user_store
            .expect_update()
            .withf(move |update, _| update.groups.contains(&group.id))
            .returning(move |update, _| Ok(Some(user(update.id, update.groups))));
        storage.api_user_store = Some(Arc::new(user_store));

        let ctx = mock_context(Arc::new(storage)).await;
        let grant = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await
            .unwrap();

        assert_eq!(GroupMembershipGrant::Added, grant);
    }

    /// A provider whose user was deleted is skipped. With no live user left, the grant falls
    /// back to a mapper.
    #[tokio::test]
    async fn deleted_users_are_skipped() {
        let group = group(vec![]);
        let live = TypedUuid::new_v4();
        let deleted = TypedUuid::new_v4();

        let mut mixed = storage(&group, Some(vec![provider(live), provider(deleted)]), None);
        let mut user_store = MockApiUserStore::new();
        user_store
            .expect_get()
            .returning(move |id, _| Ok((*id == live).then(|| user(*id, BTreeSet::new()))));
        user_store
            .expect_update()
            .withf(move |update, _| update.id == live)
            .times(1)
            .returning(move |update, _| Ok(Some(user(update.id, update.groups))));
        mixed.api_user_store = Some(Arc::new(user_store));

        let ctx = mock_context(Arc::new(mixed)).await;
        let grant = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await
            .unwrap();
        assert_eq!(GroupMembershipGrant::Added, grant);

        let mut only_deleted = storage(&group, Some(vec![provider(deleted)]), Some(vec![]));
        let mut user_store = MockApiUserStore::new();
        user_store.expect_get().returning(|_, _| Ok(None));
        user_store.expect_update().never();
        only_deleted.api_user_store = Some(Arc::new(user_store));

        let ctx = mock_context(Arc::new(only_deleted)).await;
        let grant = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await
            .unwrap();
        assert!(matches!(grant, GroupMembershipGrant::Invited { .. }));
    }

    fn invite(group: &AccessGroup<VPermission>, email: &str) -> Mapper {
        stored_mapper(&NewMapper {
            id: TypedUuid::new_v4(),
            name: "invite".to_string(),
            rule: serde_json::json!({
                "rule": "email_address",
                "email": email,
                "groups": [],
            }),
            activations: Some(0),
            max_activations: Some(1),
            expires_at: Some(Utc::now() + TimeDelta::days(1)),
            kind: MapperKind::Invite,
            group_id: Some(group.id),
        })
    }

    /// An email no user holds becomes a single use invite, naming the group by id and expiring
    #[tokio::test]
    async fn unknown_email_creates_invite() {
        let group = group(vec![]);
        let mut storage = storage(&group, Some(vec![]), Some(vec![]));
        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_list().returning(|_, _| Ok(vec![]));
        let group_id = group.id;
        mapper_store
            .expect_upsert()
            .withf(move |new| {
                new.kind == MapperKind::Invite
                    && new.group_id == Some(group_id)
                    && new.max_activations == Some(1)
                    && new.expires_at.is_some()
                    && new.rule
                        == serde_json::json!({
                            "rule": "email_address",
                            "email": "user@example.com",
                            "groups": [],
                        })
            })
            .times(1)
            .returning(|new| Ok(stored_mapper(new)));
        storage.mapper_store = Some(Arc::new(mapper_store));

        let ctx = mock_context(Arc::new(storage)).await;
        let grant = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await
            .unwrap();

        let GroupMembershipGrant::Invited { invite } = grant else {
            panic!("Expected an invite, found {grant:?}");
        };
        assert_eq!("user@example.com", invite.email);
        assert_eq!(group.id, invite.group_id);
        let expires_at = invite.expires_at.unwrap();
        assert!(expires_at > Utc::now() + TimeDelta::days(29));
        assert!(expires_at <= Utc::now() + TimeDelta::days(30));
    }

    #[tokio::test]
    async fn invite_for_same_email_is_reused() {
        let group = group(vec![]);
        let existing = invite(&group, "user@example.com");

        let mut storage = storage(&group, Some(vec![]), None);
        let returned = vec![invite(&group, "other@example.com"), existing.clone()];
        let mut mapper_store = MockMapperStore::new();
        mapper_store
            .expect_list()
            .returning(move |_, _| Ok(returned.clone()));
        mapper_store.expect_upsert().never();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(recording_event_store()));

        let ctx = mock_context(Arc::new(storage)).await;
        let grant = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await
            .unwrap();

        let GroupMembershipGrant::Invited { invite } = grant else {
            panic!("Expected an invite, found {grant:?}");
        };
        assert_eq!(existing.id, invite.id);
    }

    /// Invites are listed with who created them
    #[tokio::test]
    async fn invites_are_listed_with_their_creator() {
        let group = group(vec![]);
        let stored = invite(&group, "user@example.com");
        let creator = Principal::User(TypedUuid::new_v4());

        let mut storage = storage(&group, None, Some(vec![stored.clone()]));
        let mut event_store = MockMapperEventStore::new();
        let created = stored.clone();
        event_store.expect_list().returning(move |_, _| {
            Ok(vec![MapperEvent {
                id: TypedUuid::new_v4(),
                mapper_id: created.id,
                mapper_name: created.name.clone(),
                event: MapperEventKind::Created,
                user_id: None,
                actor: Some(creator),
                rule: created.rule.clone(),
                source: MapperSource::Dynamic,
                created_at: Utc::now(),
            }])
        });
        storage.mapper_event_store = Some(Arc::new(event_store));

        let ctx = mock_context(Arc::new(storage)).await;
        let invites = ctx
            .list_group_invites(&manager(&group), &group.id)
            .await
            .unwrap();

        assert_eq!(1, invites.len());
        assert_eq!(stored.id, invites[0].id);
        assert_eq!("user@example.com", invites[0].email);
        assert_eq!(Some(creator), invites[0].created_by);

        let other = self::group(vec![]);
        assert!(matches!(
            ctx.list_group_invites(&manager(&other), &group.id).await,
            Err(ResourceError::Restricted)
        ));
    }

    /// Only an invite to the group can be revoked through it, so a group's membership permission
    /// never reaches other mappers
    #[tokio::test]
    async fn only_invites_to_the_group_are_revoked() {
        let group = group(vec![]);
        let other = self::group(vec![]);
        let own = invite(&group, "user@example.com");
        let foreign = invite(&other, "user@example.com");
        let mut rule = invite(&group, "user@example.com");
        rule.kind = MapperKind::Rule;
        rule.group_id = None;

        let mut storage = storage(&group, None, None);
        let stored = [own.clone(), foreign.clone(), rule.clone()];
        let mut mapper_store = MockMapperStore::new();
        mapper_store
            .expect_get()
            .returning(move |id, _, _| Ok(stored.iter().find(|mapper| mapper.id == *id).cloned()));
        let own_id = own.id;
        mapper_store
            .expect_delete()
            .withf(move |id| *id == own_id)
            .times(1)
            .returning(move |_| Ok(Some(own.clone())));
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(recording_event_store()));

        let ctx = mock_context(Arc::new(storage)).await;
        let caller = manager(&group);
        for id in [foreign.id, rule.id] {
            assert!(matches!(
                ctx.revoke_group_invite(&caller, &group.id, &id).await,
                Err(ResourceError::DoesNotExist)
            ));
        }
        ctx.revoke_group_invite(&caller, &group.id, &own_id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn managing_another_group_is_restricted() {
        let group = group(vec![]);
        let other = self::group(vec![]);
        let ctx = mock_context(Arc::new(storage(&group, None, None))).await;

        let result = ctx
            .grant_group_membership(&manager(&other), &group.id, "user@example.com")
            .await;

        assert!(matches!(result, Err(ResourceError::Restricted)));
    }

    #[tokio::test]
    async fn group_permissions_the_caller_lacks_are_restricted() {
        let group = group(vec![VPermission::CreateGroup]);
        let ctx = mock_context(Arc::new(storage(&group, None, None))).await;

        let result = ctx
            .grant_group_membership(&manager(&group), &group.id, "user@example.com")
            .await;

        assert!(matches!(result, Err(ResourceError::Restricted)));
    }
}
