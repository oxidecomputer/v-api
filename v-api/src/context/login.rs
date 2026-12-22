// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use newtype_uuid::TypedUuid;
use oauth2::CsrfToken;
use std::sync::Arc;
use tracing::instrument;
use v_model::{
    LoginAttempt, LoginAttemptId, LoginAttemptState, NewLoginAttempt, OAuthClientId,
    storage::{ListPagination, LoginAttemptFilter, LoginAttemptStore, StoreError},
};

use crate::{VApiStorage, permissions::VAppPermission};

#[derive(Clone)]
pub struct LoginContext<T> {
    storage: Arc<dyn VApiStorage<T>>,
}

// TODO: Create permissions around login attempts that are assigned to only the builtin
// registration user

impl<T> LoginContext<T>
where
    T: VAppPermission,
{
    pub fn new(storage: Arc<dyn VApiStorage<T>>) -> Self {
        Self { storage }
    }

    pub fn set_storage(&mut self, storage: Arc<dyn VApiStorage<T>>) {
        self.storage = storage;
    }

    #[instrument(name = "LoginContext::create_login_attempt", skip_all)]
    pub async fn create_login_attempt(
        &self,
        attempt: NewLoginAttempt,
    ) -> Result<LoginAttempt, StoreError> {
        LoginAttemptStore::upsert(&*self.storage, attempt).await
    }

    #[instrument(name = "LoginContext::set_login_provider_authz_code", skip_all)]
    pub async fn set_login_provider_authz_code(
        &self,
        attempt: LoginAttempt,
        code: String,
    ) -> Result<LoginAttempt, StoreError> {
        let mut update: NewLoginAttempt = attempt.into();
        update.provider_authz_code = Some(code);
        update.attempt_state = LoginAttemptState::RemoteAuthenticated;
        update.authz_code = Some(CsrfToken::new_random().secret().to_string());

        LoginAttemptStore::update_if_state(&*self.storage, update, LoginAttemptState::New).await
    }

    #[instrument(name = "LoginContext::get_login_attempt", skip_all)]
    pub async fn get_login_attempt(
        &self,
        id: &TypedUuid<LoginAttemptId>,
    ) -> Result<Option<LoginAttempt>, StoreError> {
        LoginAttemptStore::get(&*self.storage, id).await
    }

    #[instrument(name = "LoginContext::get_login_attempt_for_code", skip_all)]
    pub async fn get_login_attempt_for_code(
        &self,
        code: &str,
        provider: &str,
    ) -> Result<Option<LoginAttempt>, StoreError> {
        let filter = LoginAttemptFilter {
            attempt_state: Some(vec![LoginAttemptState::RemoteAuthenticated]),
            authz_code: Some(vec![code.to_string()]),
            provider: Some(vec![provider.to_string()]),
            ..Default::default()
        };

        let mut attempts = LoginAttemptStore::list(
            &*self.storage,
            filter,
            &ListPagination {
                offset: 0,
                limit: 1,
            },
        )
        .await?;

        Ok(attempts.pop())
    }

    /// Atomically claim a login attempt by transitioning it from `RemoteAuthenticated`
    /// to `Complete`. Returns an error if the attempt has already been claimed by a
    /// concurrent request (i.e., the state is no longer `RemoteAuthenticated`).
    /// This must be called before exchanging the authorization code with the remote
    /// provider to prevent the same code from being used twice (RFC 6749 §4.1.2).
    #[instrument(name = "LoginContext::claim_login_attempt", skip_all)]
    pub async fn claim_login_attempt(
        &self,
        attempt: LoginAttempt,
    ) -> Result<LoginAttempt, StoreError> {
        let mut update: NewLoginAttempt = attempt.into();
        update.attempt_state = LoginAttemptState::Complete;

        LoginAttemptStore::update_if_state(
            &*self.storage,
            update,
            LoginAttemptState::RemoteAuthenticated,
        )
        .await
    }

    /// Look up a login attempt by the v-api-issued device code and the client
    /// id. Returns `None` if no matching attempt is found.
    #[instrument(name = "LoginContext::get_login_attempt_for_device_code", skip_all)]
    pub async fn get_login_attempt_for_device_code(
        &self,
        device_code: &str,
        client_id: &TypedUuid<OAuthClientId>,
    ) -> Result<Option<LoginAttempt>, StoreError> {
        let filter = LoginAttemptFilter {
            attempt_state: Some(vec![LoginAttemptState::New]),
            client_id: Some(vec![*client_id]),
            device_code: Some(vec![device_code.to_string()]),
            ..Default::default()
        };

        let mut attempts = LoginAttemptStore::list(
            &*self.storage,
            filter,
            &ListPagination {
                offset: 0,
                limit: 1,
            },
        )
        .await?;

        Ok(attempts.pop())
    }

    /// Atomically claim a device flow login attempt by transitioning it from `New`
    /// to `Complete`. Device flow attempts skip the `RemoteAuthenticated` state
    /// because the API server proxies both the authorization and token exchange.
    #[instrument(name = "LoginContext::claim_device_login_attempt", skip_all)]
    pub async fn claim_device_login_attempt(
        &self,
        attempt: LoginAttempt,
    ) -> Result<LoginAttempt, StoreError> {
        let mut update: NewLoginAttempt = attempt.into();
        update.attempt_state = LoginAttemptState::Complete;

        LoginAttemptStore::update_if_state(&*self.storage, update, LoginAttemptState::New).await
    }

    #[instrument(name = "LoginContext::fail_login_attempt", skip_all)]
    pub async fn fail_login_attempt(
        &self,
        attempt: LoginAttempt,
        expected_state: LoginAttemptState,
        error: Option<&str>,
        provider_error: Option<&str>,
    ) -> Result<LoginAttempt, StoreError> {
        let mut update: NewLoginAttempt = attempt.into();
        update.attempt_state = LoginAttemptState::Failed;
        update.error = error.map(|s| s.to_string());
        update.provider_error = provider_error.map(|s| s.to_string());

        LoginAttemptStore::update_if_state(&*self.storage, update, expected_state).await
    }
}
