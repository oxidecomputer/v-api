// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use dropshot::{
    ApiEndpointBodyContentType, Body, ExclusiveExtractor, ExtractorMetadata, HttpError,
    RequestContext, ServerContext, SharedExtractor, TypedBody,
};
use dropshot_authorization_header::basic::BasicAuth;
use http::header::AUTHORIZATION;
use newtype_uuid::{GenericUuid, TypedUuid};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::{Deserialize, de::DeserializeOwned};
use uuid::Uuid;
use v_model::OAuthClientId;

use super::error::OAuthErrorResponse;
use crate::{
    authn::client_assertion::JWT_BEARER_ASSERTION_TYPE, response::bad_request,
    secrets::OpenApiSecretString,
};

/// A request body along with the credentials of the client that sent it
pub struct ClientAuthenticated<B, C> {
    pub credentials: C,
    pub body: B,
}

/// The credentials that a client sent in either the basic Authorization header
/// or the body
pub enum ClientCredentials {
    Secret(ClientSecret),
    Public(PublicClient),
    Assertion(ClientAssertion),
}

/// A client id along with the secret that the client sent
pub struct ClientSecret {
    client_id: TypedUuid<OAuthClientId>,
    secret: SecretString,
    source: SecretSource,
}

impl ClientSecret {
    /// Get the id of the client
    pub fn client_id(&self) -> TypedUuid<OAuthClientId> {
        self.client_id
    }

    /// Get the secret that the client sent
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    /// Get the part of the request that the secret was sent in
    pub fn source(&self) -> SecretSource {
        self.source
    }
}

/// The id of a client that sent no other credentials
pub struct PublicClient {
    client_id: TypedUuid<OAuthClientId>,
}

impl PublicClient {
    /// Get the id of the client
    pub fn client_id(&self) -> TypedUuid<OAuthClientId> {
        self.client_id
    }
}

/// The part of a request that a client secret was sent in
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSource {
    AuthorizationHeader,
    Body,
}

/// A JWT client assertion (RFC 7523 §2.2) along with the client id that the
/// request names
pub struct ClientAssertion {
    client_id: Option<TypedUuid<OAuthClientId>>,
    assertion: String,
}

impl ClientAssertion {
    /// Get the id of the client that the request names
    pub fn client_id(&self) -> Option<TypedUuid<OAuthClientId>> {
        self.client_id
    }

    /// Get the JWT that the client sent
    pub fn assertion(&self) -> &str {
        &self.assertion
    }
}

#[cfg(test)]
impl ClientSecret {
    pub(crate) fn new(
        client_id: TypedUuid<OAuthClientId>,
        secret: SecretString,
        source: SecretSource,
    ) -> Self {
        Self {
            client_id,
            secret,
            source,
        }
    }
}

#[cfg(test)]
impl PublicClient {
    pub(crate) fn new(client_id: TypedUuid<OAuthClientId>) -> Self {
        Self { client_id }
    }
}

#[cfg(test)]
impl ClientAssertion {
    pub(crate) fn new(client_id: Option<TypedUuid<OAuthClientId>>, assertion: String) -> Self {
        Self {
            client_id,
            assertion,
        }
    }
}

/// A request body that is split into its client credentials and the remaining
/// body field
#[derive(Deserialize, JsonSchema)]
struct ClientCredentialsForm<B> {
    client_id: Option<TypedUuid<OAuthClientId>>,
    client_secret: Option<OpenApiSecretString>,
    client_assertion_type: Option<String>,
    client_assertion: Option<String>,
    #[serde(flatten)]
    body: B,
}

/// Decode a request form into the client id and the rest of the body
#[cfg(test)]
pub(crate) fn decode_form<B>(
    form: &str,
) -> Result<(Option<TypedUuid<OAuthClientId>>, B), serde_urlencoded::de::Error>
where
    B: DeserializeOwned,
{
    serde_urlencoded::from_str::<ClientCredentialsForm<B>>(form)
        .map(|form| (form.client_id, form.body))
}

#[async_trait]
impl<B, C> ExclusiveExtractor for ClientAuthenticated<B, C>
where
    B: JsonSchema + DeserializeOwned + Send + Sync + 'static,
    C: TryFrom<Option<ClientCredentials>> + Send + Sync + 'static,
    OAuthErrorResponse: From<C::Error>,
{
    async fn from_request<Context: ServerContext>(
        rqctx: &RequestContext<Context>,
        request: hyper::Request<Body>,
    ) -> Result<Self, HttpError> {
        let auth = <BasicAuth as SharedExtractor>::from_request(rqctx).await?;
        let basic = basic_credentials(
            auth.username().map(String::as_str),
            auth.password().map(String::as_str),
            rqctx.request.headers().contains_key(AUTHORIZATION),
        )?;
        let form = TypedBody::<ClientCredentialsForm<B>>::from_request(rqctx, request)
            .await?
            .into_inner();
        let assertion = assertion(form.client_assertion_type, form.client_assertion)?;
        let credentials = credentials(basic, form.client_id, form.client_secret, assertion)?;

        Ok(Self {
            credentials: C::try_from(credentials).map_err(OAuthErrorResponse::from)?,
            body: form.body,
        })
    }

    fn metadata(body_content_type: ApiEndpointBodyContentType) -> ExtractorMetadata {
        TypedBody::<ClientCredentialsForm<B>>::metadata(body_content_type)
    }
}

/// Read the client id and secret of a basic Authorization header (RFC 6749 §2.3.1)
fn basic_credentials(
    username: Option<&str>,
    password: Option<&str>,
    has_authorization_header: bool,
) -> Result<Option<(TypedUuid<OAuthClientId>, SecretString)>, OAuthErrorResponse> {
    match (username, password, has_authorization_header) {
        (Some(client_id), Some(secret), _) => Ok(Some((
            Uuid::parse_str(client_id)
                .map(TypedUuid::from_untyped_uuid)
                .map_err(|_| bad_request("Malformed client ID presented to code exchange"))?,
            SecretString::from(secret),
        ))),
        (None, None, false) => Ok(None),
        (None, None, true) => {
            Err(bad_request("The Authorization header must hold basic client credentials").into())
        }
        _ => Err(bad_request("Malformed credentials presented to code exchange").into()),
    }
}

/// Read the JWT client assertion of a request (RFC 7523 §2.2)
fn assertion(
    assertion_type: Option<String>,
    assertion: Option<String>,
) -> Result<Option<String>, OAuthErrorResponse> {
    match (assertion_type.as_deref(), assertion) {
        (None, None) => Ok(None),
        (Some(JWT_BEARER_ASSERTION_TYPE), Some(assertion)) => Ok(Some(assertion)),
        (Some(JWT_BEARER_ASSERTION_TYPE), None) => {
            Err(bad_request("Missing client_assertion").into())
        }
        _ => Err(bad_request(
            "client_assertion_type must be urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        .into()),
    }
}

/// Given all of the credentials found in a request, evaluate their correctness
fn credentials(
    basic: Option<(TypedUuid<OAuthClientId>, SecretString)>,
    client_id: Option<TypedUuid<OAuthClientId>>,
    client_secret: Option<OpenApiSecretString>,
    assertion: Option<String>,
) -> Result<Option<ClientCredentials>, OAuthErrorResponse> {
    match (basic, client_id, client_secret, assertion) {
        (Some(_), _, _, Some(_)) | (_, _, Some(_), Some(_)) => Err(bad_request(
            "Cannot provide a client assertion with other client credentials",
        )
        .into()),
        (None, client_id, None, Some(assertion)) => {
            Ok(Some(ClientCredentials::Assertion(ClientAssertion {
                client_id,
                assertion,
            })))
        }
        (Some(_), Some(_), _, None) | (Some(_), _, Some(_), None) => {
            Err(bad_request("Cannot provide both basic auth and client credentials").into())
        }
        (Some((client_id, secret)), None, None, None) => {
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id,
                secret,
                source: SecretSource::AuthorizationHeader,
            })))
        }
        (None, Some(client_id), Some(secret), None) => {
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id,
                secret: secret.0,
                source: SecretSource::Body,
            })))
        }
        (None, Some(client_id), None, None) => {
            Ok(Some(ClientCredentials::Public(PublicClient { client_id })))
        }
        (None, None, Some(_), None) => Err(bad_request("Missing client credentials").into()),
        (None, None, None, None) => Ok(None),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use mockall::predicate::eq;
    use newtype_uuid::TypedUuid;
    use secrecy::SecretString;
    use uuid::Uuid;
    use v_model::{
        OAuthClient, OAuthClientRedirectUri, OAuthClientSecret, storage::MockOAuthClientStore,
    };

    use super::{
        ClientAssertion, ClientCredentials, ClientSecret, PublicClient, SecretSource, assertion,
        basic_credentials, credentials,
    };
    use crate::{
        authn::{
            client_assertion::JWT_BEARER_ASSERTION_TYPE,
            key::{KEY_SECRET_LEN, RawKey},
        },
        context::{
            VContext,
            test_mocks::{MockStorage, mock_context},
        },
        endpoints::login::oauth::flow::error::{OAuthErrorCode, OAuthErrorResponse},
        permissions::VPermission,
        secrets::OpenApiSecretString,
    };

    /// A client presents its credentials either in a basic header or in the body, never in both
    /// and never without its id.
    #[test]
    fn credentials_come_from_one_place() {
        let client_id = TypedUuid::new_v4();
        let basic = || Some((client_id, SecretString::from("secret")));
        let body_secret = || Some(OpenApiSecretString(SecretString::from("secret")));
        let assertion = || Some("assertion".to_string());

        assert!(matches!(
            credentials(basic(), None, None, None),
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id: id,
                source: SecretSource::AuthorizationHeader,
                ..
            }))) if id == client_id
        ));
        assert!(matches!(
            credentials(None, Some(client_id), body_secret(), None),
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id: id,
                source: SecretSource::Body,
                ..
            }))) if id == client_id
        ));
        assert!(matches!(
            credentials(None, Some(client_id), None, None),
            Ok(Some(ClientCredentials::Public(PublicClient { client_id: id }))) if id == client_id
        ));
        assert!(matches!(
            credentials(None, Some(client_id), None, assertion()),
            Ok(Some(ClientCredentials::Assertion(ClientAssertion { client_id: Some(id), .. }))) if id == client_id
        ));
        assert!(matches!(
            credentials(None, None, None, assertion()),
            Ok(Some(ClientCredentials::Assertion(ClientAssertion {
                client_id: None,
                ..
            })))
        ));
        assert!(matches!(credentials(None, None, None, None), Ok(None)));

        for (basic, client_id, secret, assertion) in [
            (basic(), Some(client_id), None, None),
            (basic(), None, body_secret(), None),
            (None, None, body_secret(), None),
            (basic(), None, None, assertion()),
            (None, Some(client_id), body_secret(), assertion()),
        ] {
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                credentials(basic, client_id, secret, assertion)
                    .err()
                    .unwrap()
                    .error
            );
        }
    }

    /// An Authorization header is only read when it holds basic client credentials, and a header
    /// of any other kind is refused.
    #[test]
    fn authorization_headers_must_hold_basic_credentials() {
        let client_id = TypedUuid::<v_model::OAuthClientId>::new_v4().to_string();

        assert!(matches!(
            basic_credentials(Some(&client_id), Some("secret"), true),
            Ok(Some((id, _))) if id.to_string() == client_id
        ));
        assert!(matches!(basic_credentials(None, None, false), Ok(None)));

        for (username, password, has_header) in [
            (None, None, true),
            (Some("not-a-uuid"), Some("secret"), true),
        ] {
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                basic_credentials(username, password, has_header)
                    .err()
                    .unwrap()
                    .error
            );
        }
    }

    /// Only a JWT bearer assertion is read, and never without its type.
    #[test]
    fn assertions_must_be_jwt_bearer_assertions() {
        let jwt_bearer = || Some(JWT_BEARER_ASSERTION_TYPE.to_string());
        let saml = || Some("urn:ietf:params:oauth:client-assertion-type:saml2-bearer".to_string());
        let token = || Some("assertion".to_string());

        assert_eq!(Ok(None), assertion(None, None));
        assert_eq!(Ok(token()), assertion(jwt_bearer(), token()));

        for (assertion_type, assertion_token) in
            [(jwt_bearer(), None), (saml(), token()), (None, token())]
        {
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                assertion(assertion_type, assertion_token)
                    .unwrap_err()
                    .error
            );
        }
    }

    pub(crate) async fn mock_client() -> (VContext<VPermission>, OAuthClient, SecretString) {
        let ctx = mock_context(Arc::new(MockStorage::new())).await;
        let client_id = TypedUuid::new_v4();
        let key = RawKey::generate::<KEY_SECRET_LEN>(&Uuid::new_v4())
            .sign(ctx.signer())
            .await
            .unwrap();
        let secret_signature = key.signature().to_string();
        let client_secret = key.key();
        let redirect_uri = "https://example.com/callback";

        (
            ctx,
            OAuthClient {
                id: client_id,
                keys: vec![],
                secrets: vec![OAuthClientSecret {
                    id: TypedUuid::new_v4(),
                    oauth_client_id: client_id,
                    secret_signature,
                    created_at: Utc::now(),
                    deleted_at: None,
                }],
                redirect_uris: vec![OAuthClientRedirectUri {
                    id: TypedUuid::new_v4(),
                    oauth_client_id: client_id,
                    redirect_uri: redirect_uri.to_string(),
                    created_at: Utc::now(),
                    deleted_at: None,
                }],
                created_at: Utc::now(),
                deleted_at: None,
            },
            client_secret,
        )
    }

    #[tokio::test]
    async fn test_oauth_client_lookup_checks_redirect_uri() {
        let client_id = TypedUuid::new_v4();
        let client = OAuthClient {
            id: client_id,
            keys: vec![],
            secrets: vec![],
            redirect_uris: vec![OAuthClientRedirectUri {
                id: TypedUuid::new_v4(),
                oauth_client_id: client_id,
                redirect_uri: "https://test.oxeng.dev/callback".to_string(),
                created_at: Utc::now(),
                deleted_at: None,
            }],
            created_at: Utc::now(),
            deleted_at: None,
        };

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        let ctx = mock_context(Arc::new(storage)).await;

        let failure = ctx
            .oauth
            .get_registered_client(
                &ctx.builtin_registration_user(),
                &client_id,
                "https://not-test.oxeng.dev/callback",
            )
            .await
            .map_err(OAuthErrorResponse::from)
            .unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidRequest, failure.error);
        assert_eq!(
            Some("Invalid redirect uri".to_string()),
            failure.error_description
        );

        let success = ctx
            .oauth
            .get_registered_client(
                &ctx.builtin_registration_user(),
                &client_id,
                "https://test.oxeng.dev/callback",
            )
            .await
            .map_err(OAuthErrorResponse::from);
        assert_eq!(client_id, success.unwrap().id);
    }

    #[tokio::test]
    async fn test_exchange_checks_client_id_and_redirect() {
        let (mut ctx, client, client_secret) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();
        let wrong_client_id = TypedUuid::new_v4();

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(wrong_client_id), eq(false))
            .returning(move |_, _| Ok(None));
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));

        ctx.set_storage(Arc::new(storage));
        // 1. Verify exchange fails when passing an incorrect client id
        assert_eq!(
            Some("Unknown client id".to_string()),
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &wrong_client_id,
                    &client_secret,
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap_err()
                .error_description
        );

        // 2. Verify exchange fails when passing an incorrect redirect uri
        assert_eq!(
            Some("Invalid redirect uri".to_string()),
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &client_secret,
                    "wrong-callback-destination",
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap_err()
                .error_description
        );

        // 3. Verify a successful exchange with a client secret
        assert_eq!(
            client_id,
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &client_secret,
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap()
                .id
        );
    }

    #[tokio::test]
    async fn test_exchange_checks_for_valid_secret() {
        let (mut ctx, client, client_secret) = mock_client().await;
        let client_id = client.id;
        let redirect_uri = client.redirect_uris[0].redirect_uri.clone();

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));

        ctx.set_storage(Arc::new(storage));
        let invalid_secret =
            hex::encode(RawKey::generate::<KEY_SECRET_LEN>(&Uuid::new_v4()).expose_secret());

        assert_eq!(
            OAuthErrorCode::InvalidClient,
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &"too-short".to_string().into(),
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap_err()
                .error
        );

        assert_eq!(
            OAuthErrorCode::InvalidClient,
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &invalid_secret.into(),
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap_err()
                .error
        );

        assert_eq!(
            client_id,
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &client_secret,
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap()
                .id
        );
    }
}
