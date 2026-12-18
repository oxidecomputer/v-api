// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use dropshot::HttpError;
use schemars::JsonSchema;
use serde::Deserialize;
use v_model::permissions::PermissionStorage;

use super::{
    client_auth::{ClientAssertion, ClientCredentials},
    error::{OAuthErrorCode, OAuthErrorResponse},
    requested_scope,
    token::AccessTokenResponse,
};
use crate::{authn::audience::Audience, context::VContext, permissions::VAppPermission};

/// A client credentials token request (RFC 6749 §4.4.2)
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClientCredentialsRequest {
    /// Space delimited scopes that narrow what the token may do. An absent
    /// scope means no permissions. Use "full" for every permission the service
    /// account holds.
    pub scope: Option<String>,
    /// A resource indicator (RFC 8707 §2). Client credentials tokens are only
    /// issued for the REST API, so any other resource is refused.
    #[serde(default, deserialize_with = "super::optional_parameter")]
    pub resource: Option<String>,
}

/// A client credentials grant along with the JWT assertion (RFC 7523 §2.2) that
/// the client is authenticating with
pub struct ClientCredentialsGrant {
    scope: Option<String>,
    assertion: ClientAssertion,
}

impl ClientCredentialsRequest {
    /// Get the grant of the request for the client that sent the assertion
    pub(crate) fn grant(
        self,
        public_url: &str,
        assertion: ClientAssertion,
    ) -> Result<ClientCredentialsGrant, OAuthErrorResponse> {
        match Audience::for_resource(public_url, self.resource.as_deref()) {
            Some(Audience::Api) => Ok(ClientCredentialsGrant {
                scope: self.scope,
                assertion,
            }),
            _ => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidTarget,
                Some("Client credentials tokens are only issued for the REST API"),
            )),
        }
    }
}

impl TryFrom<Option<ClientCredentials>> for ClientAssertion {
    type Error = OAuthErrorResponse;

    fn try_from(credentials: Option<ClientCredentials>) -> Result<Self, Self::Error> {
        match credentials {
            Some(ClientCredentials::Assertion(assertion)) => Ok(assertion),
            Some(credentials) => {
                Err(credentials.refuse("Clients must authenticate only with a client assertion"))
            }
            None => Err(OAuthErrorResponse::new(
                OAuthErrorCode::InvalidClient,
                Some("Missing client_assertion"),
            )),
        }
    }
}

impl ClientCredentialsGrant {
    /// Issue a service account token to a client that authenticates with a
    /// signed assertion. When the client sends its id the id must name the
    /// client that issued the assertion.
    pub(crate) async fn exchange<T>(
        self,
        ctx: &VContext<T>,
    ) -> Result<AccessTokenResponse, OAuthErrorResponse>
    where
        T: VAppPermission + PermissionStorage,
    {
        let scope = requested_scope::<T>(self.scope.as_deref())?;

        let registration_user = ctx.builtin_registration_user();
        let client = ctx
            .oauth
            .authenticate_client(
                &registration_user,
                self.assertion.assertion(),
                self.assertion.client_id().as_ref(),
                &ctx.client_assertion_policy(),
            )
            .await?;

        let token = ctx
            .generate_service_account_token(
                &registration_user,
                &client.id,
                scope
                    .split(' ')
                    .filter(|scope| !scope.is_empty())
                    .map(|scope| scope.to_string())
                    .collect(),
            )
            .await
            .map_err(HttpError::from)?;

        Ok(AccessTokenResponse {
            access_token: token.signed_token,
            token_type: "Bearer".to_string(),
            expires_in: token.expires_in,
            scope,
            idp_token: None,
            idp_refresh_token: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use dropshot::HttpResponseError;
    use http::StatusCode;
    use newtype_uuid::TypedUuid;
    use serde_json::json;
    use std::{
        collections::HashSet,
        sync::{Arc, Mutex},
    };
    use v_model::{
        OAuthClient, OAuthClientAssertion, OAuthClientId, OAuthClientKey, ServiceAccount,
        ServiceAccountToken,
        permissions::Principal,
        storage::{
            MockOAuthClientAssertionStore, MockOAuthClientKeyStore, MockOAuthClientStore,
            MockServiceAccountStore, MockServiceAccountTokenStore, StoreError,
        },
    };

    use super::{
        AccessTokenResponse, ClientAssertion, ClientCredentialsGrant, ClientCredentialsRequest,
        OAuthErrorResponse,
    };
    use crate::{
        VContext,
        authn::{
            AuthToken,
            client_assertion::tests::{TestKey, claims, header},
            client_key::JwkThumbprint,
            jwt::{Jwt, TokenClaims},
        },
        context::test_mocks::{MockStorage, mock_context},
        endpoints::login::oauth::flow::client_auth::{
            ClientCredentials, ClientSecret, PublicClient, SecretSource,
        },
        permissions::VPermission,
    };

    /// What the token endpoint wrote to storage
    #[derive(Default)]
    struct Recorded {
        assertions: HashSet<String>,
        tokens: Vec<ServiceAccountToken>,
    }

    /// A key pair registered to a client
    struct RegisteredKey {
        client_id: TypedUuid<OAuthClientId>,
        key: TestKey,
        kid: String,
    }

    impl RegisteredKey {
        fn new(client_id: TypedUuid<OAuthClientId>) -> Self {
            let key = TestKey::new();
            let kid = key.public_jwk().thumbprint().unwrap();
            Self {
                client_id,
                key,
                kid,
            }
        }

        fn stored(&self) -> OAuthClientKey {
            OAuthClientKey {
                id: TypedUuid::new_v4(),
                oauth_client_id: self.client_id,
                thumbprint: self.kid.clone(),
                jwk: self.key.public_jwk(),
                created_at: Utc::now(),
                deleted_at: None,
            }
        }

        /// A valid assertion signed with this key that names `issuer` as the client
        fn assertion_for(&self, issuer: TypedUuid<OAuthClientId>) -> String {
            self.key.assertion(issuer, &self.kid)
        }
    }

    struct Fixture {
        ctx: VContext<VPermission>,
        client_id: TypedUuid<OAuthClientId>,
        key: RegisteredKey,
        /// A key registered to a different client that also exists
        other: RegisteredKey,
        /// A key registered to a client that has been deleted
        orphan: RegisteredKey,
        recorded: Arc<Mutex<Recorded>>,
    }

    /// A context holding the client under test and a second live client, each with one
    /// registered key, along with a key left behind by a deleted client. The service account of
    /// every live client holds `CreateGroup` and `GetMappersAll`.
    async fn fixture() -> Fixture {
        let client_id = TypedUuid::new_v4();
        let other_client_id = TypedUuid::new_v4();
        let key = RegisteredKey::new(client_id);
        let other = RegisteredKey::new(other_client_id);
        let orphan = RegisteredKey::new(TypedUuid::new_v4());
        let recorded = Arc::new(Mutex::new(Recorded::default()));

        let stored_keys = vec![key.stored(), other.stored(), orphan.stored()];
        let mut key_store = MockOAuthClientKeyStore::new();
        let listed = stored_keys.clone();
        key_store.expect_list().returning(move |filter, _| {
            let thumbprints = filter.thumbprint.unwrap_or_default();
            Ok(listed
                .iter()
                .filter(|key| thumbprints.contains(&key.thumbprint))
                .cloned()
                .collect())
        });

        // Deleted clients are filtered out by the lookup, so only the live clients are found
        let mut client_store = MockOAuthClientStore::new();
        client_store.expect_get().returning(move |id, deleted| {
            Ok(
                ([client_id, other_client_id].contains(id) && !deleted).then(|| OAuthClient {
                    id: *id,
                    secrets: vec![],
                    redirect_uris: vec![],
                    keys: stored_keys
                        .iter()
                        .filter(|key| &key.oauth_client_id == id)
                        .cloned()
                        .collect(),
                    created_at: Utc::now(),
                    deleted_at: None,
                }),
            )
        });

        let mut assertion_store = MockOAuthClientAssertionStore::new();
        let assertions = recorded.clone();
        assertion_store.expect_record().returning(move |assertion| {
            if assertions
                .lock()
                .unwrap()
                .assertions
                .insert(assertion.jti.clone())
            {
                Ok(OAuthClientAssertion {
                    oauth_client_id: assertion.oauth_client_id,
                    jti: assertion.jti,
                    expires_at: assertion.expires_at,
                    created_at: Utc::now(),
                })
            } else {
                Err(StoreError::Conflict)
            }
        });

        let mut token_store = MockServiceAccountTokenStore::new();
        let created = recorded.clone();
        token_store.expect_create().returning(move |token| {
            let token = ServiceAccountToken {
                id: token.id,
                oauth_client_id: token.oauth_client_id,
                expires_at: token.expires_at,
                revoked_at: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            created.lock().unwrap().tokens.push(token.clone());
            Ok(token)
        });
        let known = recorded.clone();
        token_store.expect_get().returning(move |id, _| {
            Ok(known
                .lock()
                .unwrap()
                .tokens
                .iter()
                .find(|token| &token.id == id)
                .cloned())
        });

        let mut account_store = MockServiceAccountStore::new();
        account_store.expect_get().returning(|id| {
            Ok(Some(ServiceAccount {
                id: *id,
                permissions: vec![VPermission::CreateGroup, VPermission::GetMappersAll].into(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                generation: 0,
            }))
        });

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        storage.oauth_client_key_store = Some(Arc::new(key_store));
        storage.oauth_client_assertion_store = Some(Arc::new(assertion_store));
        storage.service_account_token_store = Some(Arc::new(token_store));
        storage.service_account_store = Some(Arc::new(account_store));

        Fixture {
            ctx: mock_context(Arc::new(storage)).await,
            client_id,
            key,
            other,
            orphan,
            recorded,
        }
    }

    /// A grant for `scope` that authenticates with `assertion`
    fn grant(scope: Option<&str>, assertion: ClientAssertion) -> ClientCredentialsGrant {
        ClientCredentialsRequest {
            scope: scope.map(|scope| scope.to_string()),
            resource: None,
        }
        .grant("https://api.example.com", assertion)
        .unwrap()
    }

    /// The credentials of a request that authenticates with `assertion` and names `client_id`
    fn asserted(client_id: Option<TypedUuid<OAuthClientId>>, assertion: String) -> ClientAssertion {
        ClientAssertion::new(client_id, assertion)
    }

    /// The `error` member of the response body a failed request is answered with
    fn error_code<T>(result: &Result<T, OAuthErrorResponse>) -> String {
        let err = result.as_ref().err().expect("expected the request to fail");
        serde_json::to_value(err).unwrap()["error"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn get_status<T>(result: &Result<T, OAuthErrorResponse>) -> StatusCode {
        match result {
            Ok(_) => StatusCode::OK,
            Err(err) => err.status_code().as_status(),
        }
    }

    impl Fixture {
        fn assertion(&self) -> String {
            self.key.assertion_for(self.client_id)
        }

        /// The credentials of a request that authenticates with `assertion` as the client under
        /// test
        fn credentials(&self, assertion: String) -> ClientAssertion {
            asserted(Some(self.client_id), assertion)
        }

        /// Exchange `assertion` for a token as the client under test
        async fn exchange(
            &self,
            assertion: String,
            scope: Option<&str>,
        ) -> Result<AccessTokenResponse, OAuthErrorResponse> {
            grant(scope, self.credentials(assertion))
                .exchange(&self.ctx)
                .await
        }

        fn recorded_assertions(&self) -> usize {
            self.recorded.lock().unwrap().assertions.len()
        }
    }

    /// A valid assertion is exchanged for a service account token, which then resolves to the
    /// client's service account narrowed by the requested scope
    #[tokio::test]
    async fn issues_a_service_account_token() {
        let fixture = fixture().await;

        let response = fixture
            .exchange(fixture.assertion(), Some("group:info:w"))
            .await
            .unwrap();
        assert_eq!("Bearer", response.token_type);
        assert_eq!("group:info:w", response.scope);
        assert!(response.expires_in > 0);

        let token: AuthToken = Jwt::<TokenClaims>::new(&fixture.ctx, &response.access_token)
            .await
            .unwrap()
            .into();
        let caller = fixture
            .ctx
            .get_caller_from_token(Some(&token))
            .await
            .unwrap();

        assert_eq!(
            Principal::ServiceAccount(fixture.client_id),
            caller.principal
        );
        assert_eq!(
            v_model::Permissions::from(vec![VPermission::CreateGroup]),
            caller.permissions
        );
        assert_eq!(1, fixture.recorded.lock().unwrap().tokens.len());
    }

    /// An assertion is accepted once
    #[tokio::test]
    async fn refuses_a_replayed_assertion() {
        let fixture = fixture().await;
        let assertion = fixture.assertion();

        let first = fixture.exchange(assertion.clone(), None).await;
        assert_eq!(StatusCode::OK, get_status(&first));

        let replay = fixture.exchange(assertion, None).await;
        assert_eq!(StatusCode::BAD_REQUEST, get_status(&replay));
        assert_eq!("invalid_client", error_code(&replay));
        assert_eq!(1, fixture.recorded.lock().unwrap().tokens.len());
    }

    /// Only a client assertion is accepted as the credentials of a client credentials request.
    #[test]
    fn only_assertions_are_accepted() {
        let client_id = TypedUuid::new_v4();

        assert!(
            ClientAssertion::try_from(Some(ClientCredentials::Assertion(asserted(
                Some(client_id),
                "assertion".to_string()
            ))))
            .is_ok()
        );

        for credentials in [
            None,
            Some(ClientCredentials::Public(PublicClient::new(client_id))),
            Some(ClientCredentials::Secret(ClientSecret::new(
                client_id,
                "secret".to_string().into(),
                SecretSource::Body,
            ))),
        ] {
            let result = ClientAssertion::try_from(credentials);
            assert_eq!(StatusCode::BAD_REQUEST, get_status(&result));
            assert_eq!("invalid_client", error_code(&result));
        }
    }

    /// A request for an unknown scope is refused before the assertion is verified, so it never
    /// takes up the jti of the assertion
    #[tokio::test]
    async fn refuses_unknown_scopes_without_using_the_assertion() {
        let fixture = fixture().await;

        let result = fixture
            .exchange(fixture.assertion(), Some("not-a-scope"))
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, get_status(&result));
        assert_eq!("invalid_scope", error_code(&result));
        assert_eq!(0, fixture.recorded_assertions());
    }

    /// Assertions that fail authentication are refused as invalid_client, and an assertion that
    /// fails verification never takes up its jti
    #[tokio::test]
    async fn refuses_assertions_that_fail_authentication() {
        let fixture = fixture().await;
        let kid = &fixture.key.kid;

        let credentials = [
            // A key left behind by a client that has been deleted
            asserted(
                Some(fixture.orphan.client_id),
                fixture.orphan.assertion_for(fixture.orphan.client_id),
            ),
            // A kid that no client holds
            fixture.credentials(fixture.key.key.assertion(fixture.client_id, "unknown-kid")),
            // Signed by a key that is not registered under the kid
            fixture.credentials(TestKey::new().assertion(fixture.client_id, kid)),
            // An audience other than v-api
            fixture.credentials(fixture.key.key.sign(&header(kid), &{
                let mut claims = claims(fixture.client_id);
                claims["aud"] = json!("https://elsewhere");
                claims
            })),
        ];

        for credentials in credentials {
            let result = grant(None, credentials).exchange(&fixture.ctx).await;
            assert_eq!(StatusCode::BAD_REQUEST, get_status(&result));
            assert_eq!("invalid_client", error_code(&result));
        }

        assert_eq!(0, fixture.recorded_assertions());
        assert!(fixture.recorded.lock().unwrap().tokens.is_empty());
    }

    /// A client_id in the request is optional, as RFC 7521 §4.2 allows when the client
    /// authenticates with an assertion. When it is present it must name the client that issued
    /// the assertion, and a request naming another client is refused without issuing a token.
    #[tokio::test]
    async fn a_client_id_must_match_the_assertion_when_present() {
        let fixture = fixture().await;
        let assertion = fixture.assertion();

        let mismatched = grant(None, asserted(Some(TypedUuid::new_v4()), assertion.clone()))
            .exchange(&fixture.ctx)
            .await;
        assert_eq!(StatusCode::BAD_REQUEST, get_status(&mismatched));
        assert_eq!("invalid_client", error_code(&mismatched));
        assert!(fixture.recorded.lock().unwrap().tokens.is_empty());
        assert_eq!(
            0,
            fixture.recorded_assertions(),
            "a refused request must not consume the assertion"
        );

        // The same assertion is still usable once the request names the right client
        let corrected = fixture.exchange(assertion, None).await;
        assert_eq!(StatusCode::OK, get_status(&corrected));

        let without_client_id = grant(None, asserted(None, fixture.assertion()))
            .exchange(&fixture.ctx)
            .await;
        assert_eq!(StatusCode::OK, get_status(&without_client_id));
        assert_eq!(2, fixture.recorded.lock().unwrap().tokens.len());
    }

    /// A client can never act as another client. An assertion signed with one client's key that
    /// names a different client is refused even though its signature is valid, whichever client
    /// the request claims to come from.
    #[tokio::test]
    async fn refuses_an_assertion_signed_by_another_clients_key() {
        let fixture = fixture().await;
        let impersonation = fixture.other.assertion_for(fixture.client_id);

        for client_id in [fixture.client_id, fixture.other.client_id] {
            let result = grant(
                Some("full"),
                asserted(Some(client_id), impersonation.clone()),
            )
            .exchange(&fixture.ctx)
            .await;
            assert_eq!(
                StatusCode::BAD_REQUEST,
                get_status(&result),
                "{client_id:?}"
            );
            assert_eq!("invalid_client", error_code(&result));
        }

        assert_eq!(0, fixture.recorded_assertions());
        assert!(fixture.recorded.lock().unwrap().tokens.is_empty());
    }

    /// Client credentials tokens are only issued for the REST API, so a request may name the REST
    /// API as its resource and a request that names any other resource is refused.
    #[test]
    fn client_credentials_are_issued_for_the_api() {
        let request = |resource: &str| ClientCredentialsRequest {
            scope: None,
            resource: Some(resource.to_string()),
        };
        let public_url = "https://api.example.com";

        assert!(
            request(public_url)
                .grant(public_url, asserted(None, "assertion".to_string()))
                .is_ok()
        );
        for resource in [
            "https://api.example.com/mcp",
            "https://elsewhere.example.com",
        ] {
            let refused = request(resource)
                .grant(public_url, asserted(None, "assertion".to_string()))
                .err()
                .unwrap();
            assert_eq!(super::OAuthErrorCode::InvalidTarget, refused.error);
        }
    }
}
