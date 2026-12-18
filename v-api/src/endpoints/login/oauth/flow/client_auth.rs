// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use dropshot::{
    ApiEndpointBodyContentType, Body, ExclusiveExtractor, ExtractorMetadata, HttpError,
    RequestContext, ServerContext, TypedBody,
};
use dropshot_authorization_header::basic::basic_from_headers;
use http::{HeaderMap, header::AUTHORIZATION};
use newtype_uuid::{GenericUuid, TypedUuid};
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::{Deserialize, de::DeserializeOwned};
use uuid::Uuid;
use v_model::OAuthClientId;

use super::error::{OAuthErrorCode, OAuthErrorResponse};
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
/// body fields
#[derive(Deserialize, JsonSchema)]
struct ClientCredentialsForm<B> {
    #[serde(flatten)]
    credentials: ClientCredentialFields,
    #[serde(flatten)]
    body: B,
}

/// The client credential fields of a request body (RFC 6749 §2.3.1, RFC 7523 §2.2)
#[derive(Deserialize, JsonSchema)]
struct ClientCredentialFields {
    #[serde(default, deserialize_with = "super::optional_parameter")]
    client_id: Option<TypedUuid<OAuthClientId>>,
    #[serde(default, deserialize_with = "super::optional_parameter")]
    client_secret: Option<OpenApiSecretString>,
    #[serde(default, deserialize_with = "super::optional_parameter")]
    client_assertion_type: Option<String>,
    #[serde(default, deserialize_with = "super::optional_parameter")]
    client_assertion: Option<String>,
}

impl ClientCredentialFields {
    /// Get the credentials that a client sent in the body of a request
    fn credentials(self) -> Result<Option<ClientCredentials>, OAuthErrorResponse> {
        match (
            self.client_id,
            self.client_secret,
            self.client_assertion_type.as_deref(),
            self.client_assertion,
        ) {
            (None, None, None, None) => Ok(None),
            (Some(client_id), None, None, None) => {
                Ok(Some(ClientCredentials::Public(PublicClient { client_id })))
            }
            (Some(client_id), Some(secret), None, None) => {
                Ok(Some(ClientCredentials::Secret(ClientSecret {
                    client_id,
                    secret: secret.0,
                    source: SecretSource::Body,
                })))
            }
            (None, Some(_), None, None) => Err(bad_request("Missing client_id").into()),
            (client_id, None, Some(JWT_BEARER_ASSERTION_TYPE), Some(assertion)) => {
                Ok(Some(ClientCredentials::Assertion(ClientAssertion {
                    client_id,
                    assertion,
                })))
            }
            (_, None, Some(JWT_BEARER_ASSERTION_TYPE), None) => {
                Err(bad_request("Missing client_assertion").into())
            }
            (_, None, Some(_), _) | (_, None, None, Some(_)) => Err(bad_request(
                "client_assertion_type must be urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            )
            .into()),
            (_, Some(_), Some(_), _) | (_, Some(_), None, Some(_)) => Err(bad_request(
                "Cannot provide a client assertion with other client credentials",
            )
            .into()),
        }
    }
}

impl ClientSecret {
    /// Get the client secret that a client sent in the basic Authorization
    /// header of a request (RFC 6749 §2.3.1)
    fn from_authorization_header(headers: &HeaderMap) -> Result<Option<Self>, OAuthErrorResponse> {
        let basic = basic_from_headers(headers);

        match (
            basic.username(),
            basic.password(),
            headers.contains_key(AUTHORIZATION),
        ) {
            (None, None, false) => Ok(None),
            (Some(client_id), Some(secret), _) => Ok(Some(Self {
                client_id: Uuid::parse_str(client_id)
                    .map(TypedUuid::from_untyped_uuid)
                    .map_err(|_| {
                        OAuthErrorResponse::from(bad_request(
                            "Malformed client id in the Authorization header",
                        ))
                    })?,
                secret: SecretString::from(secret.as_str()),
                source: SecretSource::AuthorizationHeader,
            })),
            (None, None, true) | (Some(_), None, _) | (None, Some(_), _) => {
                Err(OAuthErrorResponse::new(
                    OAuthErrorCode::InvalidClient,
                    Some("The Authorization header must hold basic client credentials"),
                )
                .for_secret_from(SecretSource::AuthorizationHeader))
            }
        }
    }
}

impl ClientCredentials {
    /// Read the credentials that a client sent in the Authorization header and
    /// the body of a request. A client presents its credentials in only one of
    /// them, but a client that uses the Authorization header may also name
    /// itself in the body (RFC 6749 §3.2.1).
    fn read(
        headers: &HeaderMap,
        fields: ClientCredentialFields,
    ) -> Result<Option<Self>, OAuthErrorResponse> {
        let header = ClientSecret::from_authorization_header(headers)?;
        let body = fields.credentials()?;

        match (header, body) {
            (None, body) => Ok(body),
            (Some(secret), None) => Ok(Some(Self::Secret(secret))),
            (Some(secret), Some(Self::Public(client))) if client.client_id == secret.client_id => {
                Ok(Some(Self::Secret(secret)))
            }
            (Some(_), Some(Self::Public(_))) => Err(bad_request(
                "The client_id parameter does not match the basic auth credentials",
            )
            .into()),
            (Some(_), Some(Self::Secret(_))) => {
                Err(bad_request("Cannot provide both basic auth and client credentials").into())
            }
            (Some(_), Some(Self::Assertion(_))) => Err(bad_request(
                "Cannot provide a client assertion with other client credentials",
            )
            .into()),
        }
    }

    /// Refuse the credentials for a grant that does not accept them
    pub(crate) fn refuse(&self, description: &str) -> OAuthErrorResponse {
        let error = OAuthErrorResponse::new(OAuthErrorCode::InvalidClient, Some(description));
        match self {
            Self::Secret(secret) => error.for_secret_from(secret.source()),
            Self::Public(_) | Self::Assertion(_) => error,
        }
    }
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
        let form = TypedBody::<ClientCredentialsForm<B>>::from_request(rqctx, request)
            .await?
            .into_inner();
        let credentials = ClientCredentials::read(rqctx.request.headers(), form.credentials)?;

        Ok(Self {
            credentials: C::try_from(credentials).map_err(OAuthErrorResponse::from)?,
            body: form.body,
        })
    }

    fn metadata(body_content_type: ApiEndpointBodyContentType) -> ExtractorMetadata {
        TypedBody::<ClientCredentialsForm<B>>::metadata(body_content_type)
    }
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
        .map(|form| (form.credentials.client_id, form.body))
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

    use dropshot::{ErrorStatusCode, HttpResponseError};

    use base64::{Engine, prelude::BASE64_STANDARD};
    use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
    use v_model::OAuthClientId;

    use super::{
        ClientAssertion, ClientCredentialFields, ClientCredentials, ClientSecret, PublicClient,
        SecretSource,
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

    /// The credential fields of a request body
    fn fields(
        client_id: Option<TypedUuid<OAuthClientId>>,
        client_secret: Option<&str>,
        client_assertion_type: Option<&str>,
        client_assertion: Option<&str>,
    ) -> ClientCredentialFields {
        ClientCredentialFields {
            client_id,
            client_secret: client_secret
                .map(|secret| OpenApiSecretString(SecretString::from(secret))),
            client_assertion_type: client_assertion_type.map(str::to_string),
            client_assertion: client_assertion.map(str::to_string),
        }
    }

    /// Headers that hold an Authorization header with the value
    fn authorization(value: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    /// Headers that hold basic credentials for the client
    fn basic(client_id: &str, secret: &str) -> HeaderMap {
        authorization(Some(&format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!("{client_id}:{secret}"))
        )))
    }

    /// A client presents its credentials either in a basic header or in the body, never in both
    /// and never without its id. A client that uses a basic header may repeat its id in the body.
    #[test]
    fn credentials_come_from_one_place() {
        let client_id = TypedUuid::new_v4();
        let header = || basic(&client_id.to_string(), "secret");
        let none = || authorization(None);
        let jwt = Some(JWT_BEARER_ASSERTION_TYPE);

        assert!(matches!(
            ClientCredentials::read(&header(), fields(None, None, None, None)),
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id: id,
                source: SecretSource::AuthorizationHeader,
                ..
            }))) if id == client_id
        ));
        assert!(matches!(
            ClientCredentials::read(&header(), fields(Some(client_id), None, None, None)),
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id: id,
                source: SecretSource::AuthorizationHeader,
                ..
            }))) if id == client_id
        ));
        assert!(matches!(
            ClientCredentials::read(&none(), fields(Some(client_id), Some("secret"), None, None)),
            Ok(Some(ClientCredentials::Secret(ClientSecret {
                client_id: id,
                source: SecretSource::Body,
                ..
            }))) if id == client_id
        ));
        assert!(matches!(
            ClientCredentials::read(&none(), fields(Some(client_id), None, None, None)),
            Ok(Some(ClientCredentials::Public(PublicClient { client_id: id }))) if id == client_id
        ));
        assert!(matches!(
            ClientCredentials::read(&none(), fields(Some(client_id), None, jwt, Some("assertion"))),
            Ok(Some(ClientCredentials::Assertion(ClientAssertion { client_id: Some(id), .. }))) if id == client_id
        ));
        assert!(matches!(
            ClientCredentials::read(&none(), fields(None, None, jwt, Some("assertion"))),
            Ok(Some(ClientCredentials::Assertion(ClientAssertion {
                client_id: None,
                ..
            })))
        ));
        assert!(matches!(
            ClientCredentials::read(&none(), fields(None, None, None, None)),
            Ok(None)
        ));

        for (headers, fields) in [
            (
                header(),
                fields(Some(TypedUuid::new_v4()), None, None, None),
            ),
            (header(), fields(None, Some("secret"), None, None)),
            (none(), fields(None, Some("secret"), None, None)),
            (header(), fields(None, None, jwt, Some("assertion"))),
            (
                none(),
                fields(Some(client_id), Some("secret"), jwt, Some("assertion")),
            ),
        ] {
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                ClientCredentials::read(&headers, fields)
                    .err()
                    .unwrap()
                    .error
            );
        }
    }

    /// Credentials that a grant does not accept are refused with 401 when they were sent in the
    /// Authorization header (RFC 6749 §5.2).
    #[test]
    fn refused_header_credentials_are_unauthorized() {
        let client_id = TypedUuid::new_v4();
        let secret = |source| {
            ClientCredentials::Secret(ClientSecret::new(
                client_id,
                SecretString::from("secret"),
                source,
            ))
        };

        assert_eq!(
            ErrorStatusCode::UNAUTHORIZED,
            secret(SecretSource::AuthorizationHeader)
                .refuse("refused")
                .status_code()
        );
        assert_eq!(
            ErrorStatusCode::BAD_REQUEST,
            secret(SecretSource::Body).refuse("refused").status_code()
        );
    }

    /// An Authorization header is only read when it holds basic client credentials, and a header
    /// of any other kind is refused. A client id that is not a UUID is a malformed request, just
    /// as it is in the body.
    #[test]
    fn authorization_headers_must_hold_basic_credentials() {
        let client_id = TypedUuid::<OAuthClientId>::new_v4().to_string();

        assert!(matches!(
            ClientSecret::from_authorization_header(&basic(&client_id, "secret")),
            Ok(Some(ClientSecret { client_id: id, .. })) if id.to_string() == client_id
        ));
        assert!(matches!(
            ClientSecret::from_authorization_header(&authorization(None)),
            Ok(None)
        ));

        let malformed = ClientSecret::from_authorization_header(&basic("not-a-uuid", "secret"))
            .err()
            .unwrap();
        assert_eq!(
            (OAuthErrorCode::InvalidRequest, ErrorStatusCode::BAD_REQUEST),
            (malformed.error, malformed.status_code())
        );

        for headers in [
            authorization(Some("Bearer token")),
            authorization(Some(&format!(
                "Basic {}",
                BASE64_STANDARD.encode(&client_id)
            ))),
        ] {
            let error = ClientSecret::from_authorization_header(&headers)
                .err()
                .unwrap();
            assert_eq!(
                (OAuthErrorCode::InvalidClient, ErrorStatusCode::UNAUTHORIZED),
                (error.error, error.status_code())
            );
        }
    }

    /// Only a JWT bearer assertion is read, and never without its type.
    #[test]
    fn assertions_must_be_jwt_bearer_assertions() {
        let jwt_bearer = Some(JWT_BEARER_ASSERTION_TYPE);
        let saml = Some("urn:ietf:params:oauth:client-assertion-type:saml2-bearer");
        let token = Some("assertion");

        assert!(matches!(
            fields(None, None, jwt_bearer, token).credentials(),
            Ok(Some(ClientCredentials::Assertion(ClientAssertion { assertion, .. }))) if assertion == "assertion"
        ));

        for (assertion_type, assertion_token) in [(jwt_bearer, None), (saml, token), (None, token)]
        {
            assert_eq!(
                OAuthErrorCode::InvalidRequest,
                fields(None, None, assertion_type, assertion_token)
                    .credentials()
                    .err()
                    .unwrap()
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
        let multiple_id = TypedUuid::new_v4();
        let multiple = OAuthClient {
            id: multiple_id,
            redirect_uris: [
                "https://a.oxeng.dev/callback",
                "https://b.oxeng.dev/callback",
            ]
            .into_iter()
            .map(|redirect_uri| OAuthClientRedirectUri {
                id: TypedUuid::new_v4(),
                oauth_client_id: multiple_id,
                redirect_uri: redirect_uri.to_string(),
                created_at: Utc::now(),
                deleted_at: None,
            })
            .collect(),
            ..client.clone()
        };

        let mut client_store = MockOAuthClientStore::new();
        client_store
            .expect_get()
            .with(eq(client_id), eq(false))
            .returning(move |_, _| Ok(Some(client.clone())));
        client_store
            .expect_get()
            .with(eq(multiple_id), eq(false))
            .returning(move |_, _| Ok(Some(multiple.clone())));

        let mut storage = MockStorage::new();
        storage.oauth_client_store = Some(Arc::new(client_store));
        let ctx = mock_context(Arc::new(storage)).await;

        let failure = ctx
            .oauth
            .get_registered_client(
                &ctx.builtin_registration_user(),
                &client_id,
                Some("https://not-test.oxeng.dev/callback"),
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
                Some("https://test.oxeng.dev/callback"),
            )
            .await
            .map_err(OAuthErrorResponse::from);
        assert_eq!(client_id, success.unwrap().id);

        // A client with a single registered redirect URI may be named without one
        let omitted = ctx
            .oauth
            .get_registered_client(&ctx.builtin_registration_user(), &client_id, None)
            .await
            .map_err(OAuthErrorResponse::from);
        assert_eq!(client_id, omitted.unwrap().id);

        // A client with several registered redirect URIs must be named with one of them
        let ambiguous = ctx
            .oauth
            .get_registered_client(&ctx.builtin_registration_user(), &multiple_id, None)
            .await
            .map_err(OAuthErrorResponse::from)
            .unwrap_err();
        assert_eq!(OAuthErrorCode::InvalidRequest, ambiguous.error);
        assert!(
            ctx.oauth
                .get_registered_client(
                    &ctx.builtin_registration_user(),
                    &multiple_id,
                    Some("https://b.oxeng.dev/callback"),
                )
                .await
                .is_ok()
        );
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
                    &invalid_secret.clone().into(),
                    &redirect_uri,
                    &ctx
                )
                .await
                .map_err(OAuthErrorResponse::from)
                .unwrap_err()
                .error
        );

        // A wrong secret is refused before the redirect URI is checked
        assert_eq!(
            OAuthErrorCode::InvalidClient,
            ctx.oauth
                .authenticate_client_secret(
                    &ctx.builtin_registration_user(),
                    &client_id,
                    &invalid_secret.into(),
                    "https://unregistered.example/callback",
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
