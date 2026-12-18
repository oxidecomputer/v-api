// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{DateTime, Utc};
use newtype_uuid::TypedUuid;
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};
use v_model::{
    AccessGroup, AccessGroupId, Mapper, MapperId, MapperSource, NewMapper, NewMapperEvent, UserId,
    permissions::{Caller, Principal},
    schema_ext::{MapperEventKind, MapperKind},
    storage::{
        ListPagination, MapperEventFilter, MapperEventStore, MapperFilter, MapperStore, StoreError,
    },
};

use crate::{
    VApiStorage,
    endpoints::login::{UserInfo, oauth::OAuthProviderName},
    mapper::{IdentityResolver, IdentityResolverError, MappingEngine, resolve_mapped_groups},
    permissions::{VAppPermission, VPermission},
    response::{OptionalResource, ResourceError, ResourceResult, resource_restricted},
};

#[derive(Debug, thiserror::Error)]
pub enum AddMapperError {
    #[error("Mapper rule is invalid")]
    InvalidRule,
    #[error("Accounts on {0} can not be resolved")]
    UnsupportedProvider(OAuthProviderName),
    #[error(transparent)]
    Identity(#[from] IdentityResolverError),
    #[error(transparent)]
    Resource(#[from] ResourceError<StoreError>),
}

pub struct MappingContext<T> {
    engine: Option<Arc<dyn MappingEngine>>,
    storage: Arc<dyn VApiStorage<T>>,
    preset_mappers: Vec<Mapper>,
    identity_resolvers: HashMap<OAuthProviderName, Arc<dyn IdentityResolver>>,
}

impl<T> MappingContext<T>
where
    T: VAppPermission,
{
    pub fn new(storage: Arc<dyn VApiStorage<T>>) -> Self {
        Self {
            engine: None,
            storage,
            preset_mappers: Vec::new(),
            identity_resolvers: HashMap::new(),
        }
    }

    pub fn set_storage(&mut self, storage: Arc<dyn VApiStorage<T>>) {
        self.storage = storage;
    }

    pub fn set_engine(
        &mut self,
        engine: Option<Arc<dyn MappingEngine>>,
    ) -> Option<Arc<dyn MappingEngine>> {
        let previous = self.engine.take();
        self.engine = engine;
        previous
    }

    pub fn set_preset_mappers(&mut self, mappers: Vec<Mapper>) {
        self.preset_mappers = mappers;
    }

    pub fn set_identity_resolver(
        &mut self,
        provider: OAuthProviderName,
        resolver: Arc<dyn IdentityResolver>,
    ) {
        self.identity_resolvers.insert(provider, resolver);
    }

    pub fn is_preset(&self, id: &TypedUuid<MapperId>) -> bool {
        self.preset_mappers.iter().any(|m| &m.id == id)
    }

    pub fn validate(&self, value: &Value) -> bool {
        match &self.engine {
            Some(engine) => {
                tracing::trace!(?value, "Validating mapping rule");
                engine.validate_mapping_data(value) && engine.is_accepted(value)
            }
            None => {
                tracing::warn!("No mapping rule is installed to validate rules");
                false
            }
        }
    }

    pub async fn get_mappers(
        &self,
        caller: &Caller<T>,
        included_depleted: bool,
    ) -> ResourceResult<Vec<Mapper>, StoreError> {
        if caller.can(&VPermission::GetMappersAll.into()) {
            let mut mappers = MapperStore::list(
                &*self.storage,
                MapperFilter::default()
                    .depleted(included_depleted)
                    .expired(included_depleted),
                &ListPagination::unlimited(),
            )
            .await?;
            mappers.extend(self.preset_mappers.iter().cloned());

            Ok(mappers)
        } else {
            resource_restricted()
        }
    }

    /// Stores a new mapper.
    pub async fn add_mapper(
        &self,
        caller: &Caller<T>,
        visible_groups: &[AccessGroup<T>],
        new_mapper: &NewMapper,
    ) -> Result<Mapper, AddMapperError> {
        // Checked before resolving identities so that callers that can not create any mapper
        // can not trigger provider lookups. Each granted group is checked after resolution.
        if !Self::can_create_any_mapper(caller, visible_groups) {
            Err(ResourceError::Restricted.into())
        } else {
            let rule = self.resolve_identity(&new_mapper.rule).await?;

            if !self.validate(&rule) {
                Err(AddMapperError::InvalidRule)
            } else if !self.can_grant_mapping(caller, visible_groups, &rule) {
                Err(ResourceError::Restricted.into())
            } else {
                let mapper = MapperStore::upsert(
                    &*self.storage,
                    &NewMapper {
                        id: new_mapper.id,
                        name: new_mapper.name.clone(),
                        rule,
                        activations: new_mapper.activations,
                        max_activations: new_mapper.max_activations,
                        expires_at: new_mapper.expires_at,
                        // Invites are created only through the group membership endpoints
                        kind: MapperKind::Rule,
                        group_id: None,
                    },
                )
                .await
                .map_err(ResourceError::from)?;

                self.record_mapper_event(
                    &mapper,
                    MapperEventKind::Created,
                    None,
                    Some(caller.principal),
                )
                .await;

                Ok(mapper)
            }
        }
    }

    /// Stores a single use invite that adds the user with `email` to `group`. Callers must have
    /// already checked that the caller may change the group's membership.
    pub(crate) async fn add_invite(
        &self,
        caller: &Caller<T>,
        group: &AccessGroup<T>,
        email: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<Mapper, AddMapperError> {
        // The group is named by `group_id` rather than in the rule
        let rule = serde_json::json!({
            "rule": "email_address",
            "email": email,
            "groups": [],
        });
        if !self.validate(&rule) {
            return Err(AddMapperError::InvalidRule);
        }

        let id = TypedUuid::new_v4();
        let mapper = MapperStore::upsert(
            &*self.storage,
            &NewMapper {
                id,
                name: format!("invite-{}-{}", group.name, id),
                rule,
                activations: Some(0),
                max_activations: Some(1),
                expires_at: Some(expires_at),
                kind: MapperKind::Invite,
                group_id: Some(group.id),
            },
        )
        .await
        .map_err(ResourceError::from)?;

        self.record_mapper_event(
            &mapper,
            MapperEventKind::Created,
            None,
            Some(caller.principal),
        )
        .await;

        Ok(mapper)
    }

    /// The invites to a group that can still be accepted. Callers must have already checked that
    /// the caller may manage the group's membership.
    pub(crate) async fn list_invites(
        &self,
        group_id: &TypedUuid<AccessGroupId>,
    ) -> Result<Vec<Mapper>, StoreError> {
        MapperStore::list(
            &*self.storage,
            MapperFilter::default()
                .kind(Some(MapperKind::Invite))
                .group_id(Some(vec![*group_id])),
            &ListPagination::unlimited(),
        )
        .await
    }

    /// Who created each of the given mappers, where it was recorded
    pub(crate) async fn creators(
        &self,
        mapper_ids: Vec<TypedUuid<MapperId>>,
    ) -> Result<HashMap<TypedUuid<MapperId>, Principal>, StoreError> {
        Ok(MapperEventStore::list(
            &*self.storage,
            MapperEventFilter::default()
                .mapper_id(Some(mapper_ids))
                .event(Some(MapperEventKind::Created)),
            &ListPagination::unlimited(),
        )
        .await?
        .into_iter()
        .filter_map(|event| event.actor.map(|actor| (event.mapper_id, actor)))
        .collect())
    }

    /// Deletes an invite to `group_id`. Callers must have already checked that the caller may
    /// manage the group's membership.
    pub(crate) async fn revoke_invite(
        &self,
        caller: &Caller<T>,
        group_id: &TypedUuid<AccessGroupId>,
        id: &TypedUuid<MapperId>,
    ) -> ResourceResult<Mapper, StoreError> {
        // Only an invite to this group, so that a group's membership permission does not reach
        // other mappers
        let invite = MapperStore::get(&*self.storage, id, false, false)
            .await
            .optional()?;
        if invite.kind != MapperKind::Invite || invite.group_id != Some(*group_id) {
            return Err(ResourceError::DoesNotExist);
        }

        let mapper = MapperStore::delete(&*self.storage, id).await.optional()?;
        self.record_mapper_event(
            &mapper,
            MapperEventKind::Revoked,
            None,
            Some(caller.principal),
        )
        .await;

        Ok(mapper)
    }

    async fn resolve_identity(&self, rule: &Value) -> Result<Value, AddMapperError> {
        match self
            .engine
            .as_ref()
            .and_then(|engine| engine.identity_lookup(rule))
        {
            Some(lookup) => {
                let resolver = self
                    .identity_resolvers
                    .get(lookup.provider())
                    .ok_or_else(|| {
                        AddMapperError::UnsupportedProvider(lookup.provider().clone())
                    })?;
                let identity = resolver.resolve(lookup.handle()).await?;
                Ok(lookup.assign(identity))
            }
            None => Ok(rule.clone()),
        }
    }

    fn can_create_any_mapper(caller: &Caller<T>, visible_groups: &[AccessGroup<T>]) -> bool {
        caller.can(&VPermission::CreateGroupMappersAll.into())
            || visible_groups
                .iter()
                .any(|group| caller.can(&VPermission::CreateGroupMapper(group.id).into()))
    }

    // TODO: Really don't like that we are passing in the visible_groups here. Needs some more
    // thought before figuring out how this is changed.

    /// Returns true if the caller could grant everything the rule grants.
    fn can_grant_mapping(
        &self,
        caller: &Caller<T>,
        visible_groups: &[AccessGroup<T>],
        rule: &Value,
    ) -> bool {
        match self
            .engine
            .as_ref()
            .map(|engine| engine.create_mapping(rule))
        {
            Some(Ok(mapping)) => {
                let grants = mapping.grants();
                let named = grants
                    .groups
                    .iter()
                    .map(|name| visible_groups.iter().find(|group| &group.name == name))
                    .collect::<Option<Vec<_>>>();

                match named {
                    // A rule that grants no group is not tied to any group's permission
                    Some(named) if named.is_empty() => {
                        caller.can(&VPermission::CreateGroupMappersAll.into())
                    }
                    Some(named) => named.iter().all(|group| {
                        caller.can(&VPermission::CreateGroupMapper(group.id).into())
                            && caller.can_grant_all(&group.permissions)
                    }),
                    None => {
                        tracing::warn!(
                            groups = ?grants.groups,
                            "Mapping rule names a group that does not exist or is not visible"
                        );
                        false
                    }
                }
            }
            Some(Err(err)) => {
                tracing::warn!(
                    ?err,
                    "Failed to build a mapping rule to check what it grants"
                );
                false
            }
            None => {
                tracing::warn!("No mapping engine is installed to determine what a rule grants");
                false
            }
        }
    }

    pub async fn remove_mapper(
        &self,
        caller: &Caller<T>,
        id: &TypedUuid<MapperId>,
    ) -> ResourceResult<Mapper, StoreError> {
        if caller.can(&VPermission::ManageMapper(*id).into()) {
            let mapper = MapperStore::delete(&*self.storage, id).await.optional()?;
            self.record_mapper_event(
                &mapper,
                MapperEventKind::Revoked,
                None,
                Some(caller.principal),
            )
            .await;
            Ok(mapper)
        } else {
            resource_restricted()
        }
    }

    /// The permissions and groups that every matching mapper hands to the user.
    pub async fn get_mapped_fields(
        &self,
        caller: &Caller<T>,
        visible_groups: &[AccessGroup<T>],
        info: &UserInfo,
        user_id: TypedUuid<UserId>,
    ) -> ResourceResult<BTreeSet<TypedUuid<AccessGroupId>>, StoreError> {
        let mut mapped_groups = BTreeSet::new();

        // We only need to run mapping logic if there is mapping engine available to transform
        // mappers into mappings
        if let Some(engine) = &self.engine {
            // We optimistically load mappers here. We do not want to take a lock on the mappers and
            // instead handle mappers that become depleted before we can evaluate them at evaluation
            // time.
            for mapper in self.get_mappers(caller, false).await? {
                let is_preset = mapper.source == MapperSource::Preset;
                tracing::trace!(?mapper.name, is_preset, "Attempt to run mapper");

                // Try to transform this mapper into a mapping
                let mapping = engine.create_mapping(&mapper.rule);

                let mut groups = match mapping {
                    Ok(mapping) => {
                        if mapping.matches(info).await {
                            tracing::trace!(?mapper.name, "Applying mapping");
                            if mapper.kind == MapperKind::Invite {
                                // Invites name their group by id, so a renamed group still applies
                                mapper
                                    .group_id
                                    .filter(|id| visible_groups.iter().any(|group| group.id == *id))
                                    .into_iter()
                                    .collect()
                            } else {
                                resolve_mapped_groups(&mapping.grants().groups, visible_groups)
                            }
                        } else {
                            BTreeSet::default()
                        }
                    }
                    Err(err) => {
                        // Errors here can be expected. They are reported, but not acted upon
                        tracing::info!(?err, "No mapping was found for mapper");
                        BTreeSet::default()
                    }
                };

                let apply = if !groups.is_empty() {
                    if is_preset {
                        // Preset mappers always apply - no activation gating
                        true
                    } else if mapper.max_activations.is_some() {
                        // Dynamic mappers with activation limits need to consume an activation
                        match self.consume_mapping_activation(&mapper).await {
                            Ok(_) => true,
                            Err(err) => {
                                // TODO: Inspect the error. We expect to see a conflict error, and
                                // should is expected to be seen. Other errors are problematic.
                                tracing::info!(
                                    ?err,
                                    "Login may have attempted to use depleted mapper."
                                );
                                false
                            }
                        }
                    } else {
                        // Dynamic mappers without activation limits always apply
                        true
                    }
                } else {
                    false
                };

                if apply {
                    // TODO: This should hook into an audit log feature
                    self.record_mapper_event(
                        &mapper,
                        MapperEventKind::Activated,
                        Some(user_id),
                        None,
                    )
                    .await;

                    mapped_groups.append(&mut groups);
                }
            }
        };

        Ok(mapped_groups)
    }

    // TODO: Create a permission for this that only the registration user has
    async fn consume_mapping_activation(&self, mapper: &Mapper) -> Result<(), StoreError> {
        // Activations are only incremented if the rule actually has a max activation value
        let activations = mapper
            .max_activations
            .map(|_| mapper.activations.unwrap_or(0) + 1);

        let mut update: NewMapper = mapper.clone().into();
        update.activations = activations;

        MapperStore::upsert(&*self.storage, &update)
            .await
            .map(|_| ())
    }

    /// Records an event for audit purposes. A failure is logged and does not fail the change
    /// that was recorded, which has already been made.
    async fn record_mapper_event(
        &self,
        mapper: &Mapper,
        event: MapperEventKind,
        user_id: Option<TypedUuid<UserId>>,
        actor: Option<Principal>,
    ) {
        let new_event = NewMapperEvent {
            id: TypedUuid::new_v4(),
            mapper_id: mapper.id,
            mapper_name: mapper.name.clone(),
            event,
            user_id,
            actor,
            rule: mapper.rule.clone(),
            source: mapper.source,
        };

        if let Err(err) = MapperEventStore::record(&*self.storage, &new_event).await {
            tracing::warn!(?err, mapper_name = ?mapper.name, ?event, "Failed to record mapper event");
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use newtype_uuid::TypedUuid;
    use serde_json::json;
    use std::{collections::BTreeSet, sync::Arc};
    use v_model::{
        AccessGroup, AccessGroupSource, Mapper, MapperSource, NewMapper,
        permissions::{Caller, Permissions, Principal},
        schema_ext::{MapperEventKind, MapperKind},
        storage::{MockMapperEventStore, MockMapperStore, StoreError},
    };

    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{AddMapperError, MappingContext};
    use crate::{
        context::test_mocks::{MockStorage, recording_event_store},
        endpoints::login::{ExternalUserId, UserInfo, oauth::OAuthProviderName},
        mapper::{DefaultMappingEngine, IdentityResolver, IdentityResolverError, ResolvedIdentity},
        permissions::VPermission,
        response::ResourceError,
    };

    fn group(name: &str) -> AccessGroup<VPermission> {
        AccessGroup {
            id: TypedUuid::new_v4(),
            name: name.to_string(),
            permissions: vec![VPermission::CreateGroup].into(),
            source: AccessGroupSource::Dynamic,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
            generation: 0,
        }
    }

    /// A mapping context using the default engine, whose store accepts new mappers
    fn mapping_context() -> MappingContext<VPermission> {
        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_upsert().returning(|mapper| {
            Ok(Mapper {
                id: mapper.id,
                name: mapper.name.clone(),
                rule: mapper.rule.clone(),
                activations: mapper.activations,
                max_activations: mapper.max_activations,
                expires_at: mapper.expires_at,
                kind: mapper.kind,
                group_id: mapper.group_id,
                source: MapperSource::Dynamic,
                depleted_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
            })
        });

        let mut storage = MockStorage::new();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(recording_event_store()));

        let mut mapping = MappingContext::new(Arc::new(storage));
        mapping.set_engine(Some(Arc::new(DefaultMappingEngine)));
        mapping
    }

    fn mapper(groups: Vec<&str>) -> NewMapper {
        NewMapper {
            id: TypedUuid::new_v4(),
            name: "rule".to_string(),
            rule: json!({ "rule": "default", "groups": groups }),
            activations: None,
            max_activations: None,
            expires_at: None,
            kind: MapperKind::Rule,
            group_id: None,
        }
    }

    fn caller_with(permissions: Vec<VPermission>) -> Caller<VPermission> {
        Caller::from(Permissions::<VPermission>::from(permissions))
    }

    /// Mapping a user into a group is the same as adding them to it, so the creator needs the
    /// group's mapper permission and must be able to grant the group's permissions
    #[tokio::test]
    async fn creating_a_mapper_requires_the_group_mapper_permission() {
        let engineering = group("engineering");
        let other = group("other");
        let visible = vec![engineering.clone(), other.clone()];
        let mapping = mapping_context();
        let rule = mapper(vec!["engineering"]);

        for caller in [
            caller_with(vec![
                VPermission::CreateGroupMapper(other.id),
                VPermission::CreateGroup,
            ]),
            caller_with(vec![VPermission::CreateGroupMapper(engineering.id)]),
            // Membership permissions do not allow creating mappers
            caller_with(vec![
                VPermission::ManageGroupMembership(engineering.id),
                VPermission::CreateGroup,
            ]),
            caller_with(vec![
                VPermission::ManageGroupMembershipsAll,
                VPermission::CreateGroup,
            ]),
        ] {
            let refused = mapping.add_mapper(&caller, &visible, &rule).await;
            assert!(
                matches!(
                    refused,
                    Err(AddMapperError::Resource(ResourceError::Restricted))
                ),
                "{:?}",
                caller.permissions
            );
        }

        for caller in [
            caller_with(vec![
                VPermission::CreateGroupMapper(engineering.id),
                VPermission::CreateGroup,
            ]),
            caller_with(vec![
                VPermission::CreateGroupMappers(BTreeSet::from([engineering.id, other.id])),
                VPermission::CreateGroup,
            ]),
            caller_with(vec![
                VPermission::CreateGroupMappersAll,
                VPermission::CreateGroup,
            ]),
        ] {
            assert!(
                mapping.add_mapper(&caller, &visible, &rule).await.is_ok(),
                "{:?}",
                caller.permissions
            );
        }
    }

    /// A rule that adds users to no group is not covered by any one group's permission
    #[tokio::test]
    async fn creating_a_mapper_for_no_groups_requires_all() {
        let engineering = group("engineering");
        let visible = vec![engineering.clone()];
        let mapping = mapping_context();
        let rule = mapper(vec![]);

        let refused = mapping
            .add_mapper(
                &caller_with(vec![VPermission::CreateGroupMapper(engineering.id)]),
                &visible,
                &rule,
            )
            .await;
        assert!(matches!(
            refused,
            Err(AddMapperError::Resource(ResourceError::Restricted))
        ));

        assert!(
            mapping
                .add_mapper(
                    &caller_with(vec![VPermission::CreateGroupMappersAll]),
                    &visible,
                    &rule
                )
                .await
                .is_ok()
        );
    }

    /// Every group a rule names must be one the caller can see. A name that resolves to nothing
    /// could later resolve to a group someone else creates, and a group the caller can not see
    /// is not theirs to hand out, so both are refused.
    #[tokio::test]
    async fn creating_a_mapper_refuses_groups_the_caller_can_not_see() {
        let mapping = mapping_context();
        let visible = vec![group("engineering")];
        let rule = mapper(vec!["engineering", "not-visible"]);

        let caller = caller_with(vec![
            VPermission::CreateGroupMappersAll,
            VPermission::CreateGroup,
        ]);
        let refused = mapping.add_mapper(&caller, &visible, &rule).await;
        assert!(matches!(
            refused,
            Err(AddMapperError::Resource(ResourceError::Restricted))
        ));
    }

    /// A resolver that answers every lookup with the same account and counts its lookups.
    #[derive(Default)]
    struct FakeResolver {
        lookups: AtomicUsize,
    }

    #[async_trait]
    impl IdentityResolver for FakeResolver {
        async fn resolve(&self, _handle: &str) -> Result<ResolvedIdentity, IdentityResolverError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(ResolvedIdentity {
                id: "1001".to_string(),
                handle: "trusted-dev".to_string(),
            })
        }
    }

    fn github_mapper() -> NewMapper {
        NewMapper {
            rule: json!({ "rule": "github_username", "github_username": "Trusted-Dev", "groups": ["engineering"] }),
            ..mapper(vec![])
        }
    }

    fn mapper_admin(group: &AccessGroup<VPermission>) -> Caller<VPermission> {
        caller_with(vec![
            VPermission::CreateGroupMapper(group.id),
            VPermission::CreateGroup,
        ])
    }

    /// A GitHub username rule is stored pinned to the account id that GitHub resolves.
    #[tokio::test]
    async fn github_username_rule_is_pinned_when_stored() {
        let engineering = group("engineering");
        let resolver = Arc::new(FakeResolver::default());
        let mut mapping = mapping_context();
        mapping.set_identity_resolver(OAuthProviderName::GitHub, resolver.clone());

        let stored = mapping
            .add_mapper(
                &mapper_admin(&engineering),
                std::slice::from_ref(&engineering),
                &github_mapper(),
            )
            .await
            .unwrap();

        assert_eq!(
            json!({ "rule": "github_username", "github_username": "trusted-dev", "github_id": "1001", "groups": ["engineering"] }),
            stored.rule
        );
        assert_eq!(1, resolver.lookups.load(Ordering::SeqCst));
    }

    /// Rules that do not name an external account are stored without contacting any provider.
    #[tokio::test]
    async fn other_rules_do_not_resolve_identities() {
        let engineering = group("engineering");
        let resolver = Arc::new(FakeResolver::default());
        let mut mapping = mapping_context();
        mapping.set_identity_resolver(OAuthProviderName::GitHub, resolver.clone());

        assert!(
            mapping
                .add_mapper(
                    &mapper_admin(&engineering),
                    std::slice::from_ref(&engineering),
                    &mapper(vec!["engineering"])
                )
                .await
                .is_ok()
        );
        assert_eq!(0, resolver.lookups.load(Ordering::SeqCst));
    }

    /// Callers who can not create mappers never cause a lookup.
    #[tokio::test]
    async fn unauthorized_callers_do_not_resolve_identities() {
        let engineering = group("engineering");
        let resolver = Arc::new(FakeResolver::default());
        let mut mapping = mapping_context();
        mapping.set_identity_resolver(OAuthProviderName::GitHub, resolver.clone());

        let refused = mapping
            .add_mapper(
                &caller_with(vec![]),
                std::slice::from_ref(&engineering),
                &github_mapper(),
            )
            .await;
        assert!(matches!(
            refused,
            Err(AddMapperError::Resource(ResourceError::Restricted))
        ));
        assert_eq!(0, resolver.lookups.load(Ordering::SeqCst));
    }

    /// A GitHub username rule can not be stored when GitHub is not a configured provider.
    #[tokio::test]
    async fn github_username_rule_requires_a_github_resolver() {
        let engineering = group("engineering");
        let refused = mapping_context()
            .add_mapper(
                &mapper_admin(&engineering),
                std::slice::from_ref(&engineering),
                &github_mapper(),
            )
            .await;

        assert!(matches!(
            refused,
            Err(AddMapperError::UnsupportedProvider(
                OAuthProviderName::GitHub
            ))
        ));
    }

    fn preset_mapper(name: &str, rule: serde_json::Value) -> Mapper {
        Mapper {
            id: TypedUuid::new_v4(),
            name: name.to_string(),
            rule,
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
    }

    /// A login applies exactly the groups of each rule it matches, resolved against the groups
    /// the caller can see. A rule that does not match contributes nothing.
    #[tokio::test]
    async fn logins_apply_exactly_the_grants_of_matching_rules() {
        let engineering = group("engineering");
        let admins = group("admins");
        let visible = vec![engineering.clone(), admins];

        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_list().returning(|_, _| Ok(vec![]));
        let mut storage = MockStorage::new();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(recording_event_store()));

        let mut mapping = MappingContext::new(Arc::new(storage));
        mapping.set_engine(Some(Arc::new(DefaultMappingEngine)));
        mapping.set_preset_mappers(vec![
            preset_mapper(
                "matching",
                json!({ "rule": "default", "groups": ["engineering"] }),
            ),
            preset_mapper(
                "not-matching",
                json!({
                    "rule": "email_address",
                    "email": "someone-else@example.com",
                    "groups": ["admins"],
                }),
            ),
        ]);

        let registration = caller_with(vec![VPermission::GetMappersAll]);
        let user = UserInfo {
            external_id: ExternalUserId::MagicLink("user@example.com".to_string()),
            verified_emails: vec!["user@example.com".to_string()],
            display_name: None,
            idp_token: None,
        };

        let groups = mapping
            .get_mapped_fields(&registration, &visible, &user, TypedUuid::new_v4())
            .await
            .unwrap();

        assert_eq!(BTreeSet::from([engineering.id]), groups);
    }

    /// New mappers must use the current shape, even when the caller could grant everything the
    /// original shape asks for. The caller is shown to be allowed to create the same rule in the
    /// current shape, so the refusals can only come from the shape of the rule.
    #[tokio::test]
    async fn creating_a_mapper_refuses_the_original_shape() {
        let engineering = group("engineering");
        let visible = vec![engineering.clone()];
        let mapping = mapping_context();
        let caller = caller_with(vec![
            VPermission::CreateGroupMappersAll,
            VPermission::CreateGroup,
        ]);

        let current = NewMapper {
            rule: json!({ "rule": "default", "groups": ["engineering"] }),
            ..mapper(vec![])
        };
        assert!(
            mapping
                .add_mapper(&caller, &visible, &current)
                .await
                .is_ok(),
            "the caller must be able to create the rule in the current shape"
        );

        for rule in [
            json!({
                "rule": "default",
                "permissions": serde_json::to_value(Permissions::<VPermission>::from(vec![VPermission::CreateGroup])).unwrap(),
                "groups": ["engineering"],
            }),
            json!({ "rule": "default" }),
        ] {
            let new_mapper = NewMapper {
                rule: rule.clone(),
                ..mapper(vec![])
            };
            let refused = mapping.add_mapper(&caller, &visible, &new_mapper).await;
            assert!(
                matches!(refused, Err(AddMapperError::InvalidRule)),
                "{rule}"
            );
        }
    }

    fn principal_event_store(event: MapperEventKind, principal: Principal) -> MockMapperEventStore {
        let mut store = MockMapperEventStore::new();
        store
            .expect_record()
            .withf(move |new| {
                new.event == event && new.actor == Some(principal) && new.user_id.is_none()
            })
            .times(1)
            .returning(|_| Err(StoreError::Unknown));
        store
    }

    /// Creating a mapper records who created it. A failure to record does not fail the creation.
    #[tokio::test]
    async fn creating_a_mapper_records_the_creator() {
        let engineering = group("engineering");
        let visible = vec![engineering.clone()];
        let caller = mapper_admin(&engineering);

        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_upsert().returning(|mapper| {
            Ok(Mapper {
                id: mapper.id,
                name: mapper.name.clone(),
                rule: mapper.rule.clone(),
                activations: mapper.activations,
                max_activations: mapper.max_activations,
                expires_at: mapper.expires_at,
                kind: mapper.kind,
                group_id: mapper.group_id,
                source: MapperSource::Dynamic,
                depleted_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: None,
            })
        });
        let mut storage = MockStorage::new();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(principal_event_store(
            MapperEventKind::Created,
            caller.principal,
        )));

        let mut mapping = MappingContext::new(Arc::new(storage));
        mapping.set_engine(Some(Arc::new(DefaultMappingEngine)));

        assert!(
            mapping
                .add_mapper(&caller, &visible, &mapper(vec!["engineering"]))
                .await
                .is_ok()
        );
    }

    /// Deleting a mapper records who revoked it
    #[tokio::test]
    async fn deleting_a_mapper_records_the_revoker() {
        let id = TypedUuid::new_v4();
        let caller = caller_with(vec![VPermission::ManageMapper(id)]);

        let mut mapper_store = MockMapperStore::new();
        mapper_store.expect_delete().returning(|id| {
            Ok(Some(Mapper {
                id: *id,
                name: "removed".to_string(),
                rule: json!({ "rule": "default", "groups": [] }),
                activations: None,
                max_activations: None,
                expires_at: None,
                kind: MapperKind::Rule,
                group_id: None,
                source: MapperSource::Dynamic,
                depleted_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                deleted_at: Some(Utc::now()),
            }))
        });
        let mut storage = MockStorage::new();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(principal_event_store(
            MapperEventKind::Revoked,
            caller.principal,
        )));

        let mapping = MappingContext::<VPermission>::new(Arc::new(storage));
        assert_eq!(id, mapping.remove_mapper(&caller, &id).await.unwrap().id);
    }

    /// An invite names its group by id, so it applies even if the group was renamed
    #[tokio::test]
    async fn invites_apply_their_group_by_id() {
        let renamed = group("renamed");
        let visible = vec![renamed.clone()];
        let invite = Mapper {
            id: TypedUuid::new_v4(),
            name: "invite".to_string(),
            rule: json!({
                "rule": "email_address",
                "email": "user@example.com",
                "groups": [],
            }),
            activations: Some(0),
            max_activations: Some(1),
            expires_at: None,
            kind: MapperKind::Invite,
            group_id: Some(renamed.id),
            source: MapperSource::Dynamic,
            depleted_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            deleted_at: None,
        };

        let mut mapper_store = MockMapperStore::new();
        let listed = invite.clone();
        mapper_store
            .expect_list()
            .returning(move |_, _| Ok(vec![listed.clone()]));
        let activated = invite.clone();
        mapper_store
            .expect_upsert()
            .times(1)
            .returning(move |_| Ok(activated.clone()));
        let mut storage = MockStorage::new();
        storage.mapper_store = Some(Arc::new(mapper_store));
        storage.mapper_event_store = Some(Arc::new(recording_event_store()));

        let mut mapping = MappingContext::new(Arc::new(storage));
        mapping.set_engine(Some(Arc::new(DefaultMappingEngine)));

        let registration = caller_with(vec![VPermission::GetMappersAll]);
        let user = |email: &str| UserInfo {
            external_id: ExternalUserId::MagicLink(email.to_string()),
            verified_emails: vec![email.to_string()],
            display_name: None,
            idp_token: None,
        };

        let groups = mapping
            .get_mapped_fields(
                &registration,
                &visible,
                &user("user@example.com"),
                TypedUuid::new_v4(),
            )
            .await
            .unwrap();
        assert_eq!(BTreeSet::from([renamed.id]), groups);
    }
}
