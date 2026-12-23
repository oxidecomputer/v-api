// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{TimeDelta, Utc};
use newtype_uuid::{GenericUuid, TypedUuid};
use std::{ops::Add, sync::Arc};
use tracing::instrument;
use v_model::{
    LinkRequest, LinkRequestId, NewLinkRequest, UserId, UserProviderId,
    permissions::Caller,
    storage::{LinkRequestStore, StoreError},
};

use super::user::CallerCredential;
use crate::{
    VApiStorage,
    authn::{
        Sign,
        key::{NONCE_SECRET_LEN, RawKey, SignedKey},
    },
    permissions::{VAppPermission, VPermission},
    response::{ResourceResult, resource_restricted},
};

#[derive(Clone)]
pub struct LinkContext<T> {
    storage: Arc<dyn VApiStorage<T>>,
}

impl<T> LinkContext<T>
where
    T: VAppPermission,
{
    pub fn new(storage: Arc<dyn VApiStorage<T>>) -> Self {
        Self { storage }
    }

    pub fn set_storage(&mut self, storage: Arc<dyn VApiStorage<T>>) {
        self.storage = storage;
    }

    // TODO: Need a permission for this action
    #[instrument(name = "LinkContext::get_link_request", skip_all)]
    pub async fn get_link_request(
        &self,
        id: &TypedUuid<LinkRequestId>,
    ) -> Result<Option<LinkRequest>, StoreError> {
        LinkRequestStore::get(&*self.storage, id, false, false).await
    }

    #[instrument(name = "LinkContext::create_link_request_token", skip_all, fields(caller = ?caller.principal))]
    pub async fn create_link_request_token(
        &self,
        caller: &Caller<T>,
        signer: &dyn Sign,
        source_provider: &TypedUuid<UserProviderId>,
        source_user: &TypedUuid<UserId>,
        target: &TypedUuid<UserId>,
    ) -> ResourceResult<SignedKey, StoreError> {
        // Starting a link hands the login identity of the source user to
        // another user. Only the source user may start it, and only through a
        // credential that the source user issued.
        if caller.is(source_user)
            && caller.holds_owner_issued_credential()
            && caller.can(&VPermission::CreateUserApiProviderLinkToken.into())
        {
            let link_id = TypedUuid::new_v4();
            let secret = RawKey::generate::<NONCE_SECRET_LEN>(link_id.as_untyped_uuid());
            let signed = secret.sign(signer).await.unwrap();

            Ok(LinkRequestStore::upsert(
                &*self.storage,
                &NewLinkRequest {
                    id: link_id,
                    source_provider_id: *source_provider,
                    source_user_id: *source_user,
                    target_user_id: *target,
                    secret_signature: signed.signature().to_string(),
                    expires_at: Utc::now().add(TimeDelta::try_minutes(15).unwrap()),
                    completed_at: None,
                },
            )
            .await
            .map(|_| signed)?)
        } else {
            resource_restricted()
        }
    }
}
