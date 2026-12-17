// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_STANDARD};
use crc32c::crc32c;
use dropshot::{HttpError, RequestContext, SharedExtractor};
use dropshot_authorization_header::bearer::BearerAuth;
use google_cloudkms1::{
    CloudKMS, api::AsymmetricSignRequest, hyper_rustls::HttpsConnector,
    hyper_util::client::legacy::connect::HttpConnector,
};
use rsa::sha2::{Digest, Sha256};
use rsa::{
    pkcs1v15::Signature,
    pkcs1v15::{SigningKey, VerifyingKey},
    signature::{SignatureEncoding, Signer as RsaSigner, Verifier as RsaVerifier},
};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use thiserror::Error;
use v_api_param::ParamResolutionError;
use v_model::permissions::PermissionStorage;

use crate::{
    authn::{
        jwt::{ServiceAccountClaims, TokenClaims, UserClaims},
        key::{KEY_SECRET_LEN, RawKey},
    },
    context::{ApiContext, VContext},
    permissions::VAppPermission,
    util::response::unauthorized,
};

use self::{audience::Audience, jwt::Jwt};

pub mod audience;
pub mod client_assertion;
pub mod client_key;
pub mod jwt;
pub mod key;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Failed to extract token")]
    FailedToExtract,
    #[error("Request does not have a token")]
    NoToken,
}

// A token that provides authentication and optionally (JWT) authorization claims
pub enum AuthToken {
    ServiceAccount(Jwt<ServiceAccountClaims>),
    User(UserToken),
}

pub enum UserToken {
    ApiKey(RawKey),
    Session(Jwt<UserClaims>),
}

impl Debug for AuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(UserToken::ApiKey(_)) => f.debug_struct("AuthToken").finish(),
            Self::User(UserToken::Session(jwt)) => {
                f.debug_struct("AuthToken").field("jwt", jwt).finish()
            }
            Self::ServiceAccount(jwt) => f
                .debug_struct("AuthToken")
                .field("service_account", jwt)
                .finish(),
        }
    }
}

impl From<Jwt<TokenClaims>> for AuthToken {
    fn from(jwt: Jwt<TokenClaims>) -> Self {
        match jwt.claims {
            TokenClaims::User(claims) => AuthToken::User(UserToken::Session(Jwt { claims })),
            TokenClaims::ServiceAccount(claims) => AuthToken::ServiceAccount(Jwt { claims }),
        }
    }
}

impl AuthToken {
    /// Extract the token of a request that was issued for the resource that serves the request
    pub async fn extract<T>(
        rqctx: &RequestContext<impl ApiContext<AppPermissions = T>>,
    ) -> Result<AuthToken, AuthError>
    where
        T: VAppPermission + PermissionStorage,
    {
        let bearer = BearerAuth::from_request(rqctx).await.map_err(|err| {
            tracing::info!(?err, "Failed to extract bearer auth for auth token");
            AuthError::FailedToExtract
        })?;

        let token = bearer.consume().ok_or(AuthError::NoToken)?;

        let ctx = rqctx.v_ctx();
        Self::decode(ctx, &token, ctx.audience(&rqctx.request)).await
    }

    /// Decode a token that was issued for the audience. API keys are only issued for the REST
    /// API.
    pub(crate) async fn decode<T>(
        ctx: &VContext<T>,
        token: &str,
        audience: Audience,
    ) -> Result<AuthToken, AuthError>
    where
        T: VAppPermission,
    {
        match (
            Jwt::<TokenClaims>::for_audience(ctx, token, audience).await,
            audience,
        ) {
            (Ok(jwt), _) => {
                tracing::trace!("Extracted auth token");
                Ok(jwt.into())
            }
            (Err(err), Audience::Api) => {
                tracing::debug!(
                    ?err,
                    token_size = token.len(),
                    "Token is not a JWT, falling back to API key"
                );

                Ok(AuthToken::User(UserToken::ApiKey(
                    RawKey::decode::<KEY_SECRET_LEN>(token).map_err(|err| {
                        tracing::info!(?err, "Failed to parse API key");
                        AuthError::FailedToExtract
                    })?,
                )))
            }
            #[cfg(feature = "mcp")]
            (Err(err), Audience::Mcp) => {
                tracing::info!(?err, "Token is not a JWT issued for the MCP resource");
                Err(AuthError::FailedToExtract)
            }
        }
    }
}

impl From<AuthError> for HttpError {
    fn from(err: AuthError) -> Self {
        tracing::trace!(?err, "Failed to extract auth token");
        unauthorized()
    }
}

#[derive(Debug, Error)]
pub enum SigningKeyError {
    #[error("Cloud signing failed: {0}")]
    CloudKmsError(#[from] Box<CloudKmsError>),
    #[error("Failed to immediately verify generated signature")]
    GeneratedInvalidSignature,
    #[error("Failed to parse private key: {0}")]
    InvalidPrivateKey(#[from] rsa::pkcs8::Error),
    #[error("Failed to parse public key: {0}")]
    InvalidPublicKey(#[from] rsa::pkcs8::spki::Error),
    #[error("Key does not support the requested function")]
    KeyDoesNotSupportFunction,
    #[error("Failed to resolve parameter")]
    Param(#[from] ParamResolutionError),
    #[error("Invalid signature: {0}")]
    Signature(#[from] rsa::signature::Error),
}

#[derive(Debug, Default)]
pub struct VerificationResult {
    pub verified: bool,
    pub errors: Vec<Option<SigningKeyError>>,
}

#[async_trait]
pub trait Sign: Send + Sync {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningKeyError>;
}

#[async_trait]
pub trait Verify: Send + Sync {
    fn verify(&self, message: &[u8], signature: &[u8]) -> VerificationResult;
}

// A signer that stores a local in memory key for signing new JWTs
pub struct LocalSigningKey {
    signing_key: SigningKey<Sha256>,
}

impl LocalSigningKey {
    pub fn new(signing_key: SigningKey<Sha256>) -> Self {
        Self { signing_key }
    }
}

// A signer that stores a local in memory key for verifying JWTs
pub struct LocalVerifyingKey {
    verifying_key: VerifyingKey<Sha256>,
}

impl LocalVerifyingKey {
    pub fn new(verifying_key: VerifyingKey<Sha256>) -> Self {
        Self { verifying_key }
    }
}

#[derive(Debug, Error)]
pub enum CloudKmsError {
    #[error(transparent)]
    ClientError(#[from] google_cloudkms1::Error),
    #[error("Signature received failed CRC check")]
    CorruptedSignature,
    #[error("CloudKMS did not verify the digest CRC32C sent with the request")]
    DigestCrc32cNotVerified,
    #[error("Failed to decode signature: {0}")]
    FailedToDecodeSignature(#[from] base64::DecodeError),
    #[error("Failed to deserialize response: {0}")]
    FailedToDeserialize(serde_json::error::Error),
    #[error("CloudKMS returned an invalid public key: {0}")]
    InvalidPem(#[from] rsa::pkcs8::spki::Error),
    #[error("CloudKMS did not return a public key")]
    MissingPem,
    #[error("CloudKMS signing request did not return a signature")]
    MissingSignature,
    #[error("Failed to find remote key")]
    RemoteKeyAuthMissing(#[from] std::io::Error),
}

// Signer that relies on a private key stored in GCP. This signer never
// has direct access to the private key
pub struct CloudKmsSigningKey {
    client: CloudKMS<HttpsConnector<HttpConnector>>,
    key_name: String,
}

impl CloudKmsSigningKey {
    pub fn new(client: CloudKMS<HttpsConnector<HttpConnector>>, key_name: String) -> Self {
        Self { client, key_name }
    }
}

// Verifier that fetches and stores a public key from Cloud KMS.
pub struct CloudKmsVerifyingKey {
    verifying_key: VerifyingKey<Sha256>,
}

impl CloudKmsVerifyingKey {
    pub fn new(verifying_key: VerifyingKey<Sha256>) -> Self {
        Self { verifying_key }
    }
}

// A fallback type for deserializing signature responses. google-cloudkms1 currently fails to decode
// the base64 signature due to assuming it to be url safe
#[derive(Debug, Serialize, Deserialize)]
pub struct CloudKmsSignatureResponse {
    pub name: String,
    // #[serde(with = "serde_bytes")]
    pub signature: String,
    #[serde(rename = "signatureCrc32c")]
    pub signature_crc32c: String,
}

pub struct Signer {
    pub kid: String,
    pub key: SignerKey,
}

impl Signer {
    pub fn new(kid: String, key: SignerKey) -> Self {
        Self { kid, key }
    }
}

pub enum SignerKey {
    Local(LocalSigningKey),
    Ckms(CloudKmsSigningKey),
}

impl Signer {
    pub async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningKeyError> {
        match &self.key {
            SignerKey::Local(local) => {
                tracing::trace!("Signing message");
                let signature = local.signing_key.try_sign(message)?.to_vec();

                Ok(signature)
            }
            SignerKey::Ckms(ckms) => {
                let mut hasher = Sha256::new();
                hasher.update(message);
                let digest = hasher.finalize();

                let check = crc32c(&digest);

                let response = ckms
                    .client
                    .projects()
                    .locations_key_rings_crypto_keys_crypto_key_versions_asymmetric_sign(
                        AsymmetricSignRequest {
                            data: None,
                            data_crc32c: None,
                            digest: Some(google_cloudkms1::api::Digest {
                                sha256: Some(digest.to_vec()),
                                sha384: None,
                                sha512: None,
                            }),
                            digest_crc32c: Some(check as i64),
                        },
                        &ckms.key_name,
                    )
                    .doit()
                    .await;

                tracing::info!("Received response from remote signer");

                let signature = match response {
                    Ok((_, response)) => {
                        tracing::info!("Library deserialization succeeded");

                        // Google should always be verifying our input
                        if response.verified_digest_crc32c != Some(true) {
                            Err(Box::new(CloudKmsError::DigestCrc32cNotVerified))
                        } else {
                            response
                                .signature
                                .ok_or_else(|| Box::new(CloudKmsError::MissingSignature))
                                .and_then(|signature| {
                                    // Verify the CRC32C of the returned signature to detect
                                    // corruption in transit
                                    match response.signature_crc32c {
                                        Some(expected_crc)
                                            if crc32c(&signature) as i64 != expected_crc =>
                                        {
                                            Err(Box::new(CloudKmsError::CorruptedSignature))
                                        }
                                        _ => Ok(signature),
                                    }
                                })
                        }
                    }
                    Err(google_cloudkms1::Error::JsonDecodeError(body, _)) => {
                        tracing::info!("Using fallback deserialization");
                        serde_json::from_str::<CloudKmsSignatureResponse>(&body)
                            .map_err(CloudKmsError::FailedToDeserialize)
                            .map_err(Box::new)
                            .and_then(|resp| {
                                BASE64_STANDARD
                                    .decode(&resp.signature)
                                    .map_err(CloudKmsError::FailedToDecodeSignature)
                                    .map_err(Box::new)
                                    .and_then(|decoded| {
                                        let check = crc32c(&decoded);
                                        let check_valid = resp
                                            .signature_crc32c
                                            .parse::<u32>()
                                            .map(|resp_check| resp_check == check)
                                            .unwrap_or(false);

                                        if check_valid {
                                            Ok(decoded)
                                        } else {
                                            Err(Box::new(CloudKmsError::CorruptedSignature))
                                        }
                                    })
                            })
                    }
                    Err(err) => Err(Box::new(CloudKmsError::from(err))),
                }?;

                Ok(signature)
            }
        }
    }
}

#[async_trait]
impl Sign for Signer {
    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SigningKeyError> {
        Signer::sign(self, message).await
    }
}

pub enum Verifier {
    Local(LocalVerifyingKey),
    Ckms(CloudKmsVerifyingKey),
}

impl Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> VerificationResult {
        match self {
            Verifier::Local(local) => {
                let signature = Signature::try_from(signature);
                tracing::trace!("Verifying message");
                match signature {
                    Ok(signature) => {
                        let verification_result = local.verifying_key.verify(message, &signature);
                        match verification_result {
                            Ok(()) => VerificationResult {
                                verified: true,
                                errors: vec![None],
                            },
                            Err(err) => VerificationResult {
                                verified: false,
                                errors: vec![Some(SigningKeyError::from(err))],
                            },
                        }
                    }
                    Err(err) => VerificationResult {
                        verified: false,
                        errors: vec![Some(SigningKeyError::from(err))],
                    },
                }
            }
            Verifier::Ckms(ckms) => {
                let signature = Signature::try_from(signature);
                tracing::trace!("Verifying message");
                match signature {
                    Ok(signature) => {
                        let verification_result = ckms.verifying_key.verify(message, &signature);
                        match verification_result {
                            Ok(()) => VerificationResult {
                                verified: true,
                                errors: vec![None],
                            },
                            Err(err) => VerificationResult {
                                verified: false,
                                errors: vec![Some(SigningKeyError::from(err))],
                            },
                        }
                    }
                    Err(err) => VerificationResult {
                        verified: false,
                        errors: vec![Some(SigningKeyError::from(err))],
                    },
                }
            }
        }
    }
}

impl Verify for Verifier {
    fn verify(&self, message: &[u8], signature: &[u8]) -> VerificationResult {
        Verifier::verify(self, message, signature)
    }
}

// impl AsymmetricKey {
//     fn cloud_kms_key_name(&self) -> Option<String> {
//         match self {
//             AsymmetricKey::CkmsSigner {
//                 version,
//                 key,
//                 keyring,
//                 location,
//                 project,
//                 ..
//             } => Some(format!(
//                 "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}/cryptoKeyVersions/{}",
//                 project, location, keyring, key, version
//             )),
//             AsymmetricKey::CkmsVerifier {
//                 version,
//                 key,
//                 keyring,
//                 location,
//                 project,
//                 ..
//             } => Some(format!(
//                 "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}/cryptoKeyVersions/{}",
//                 project, location, keyring, key, version
//             )),
//             _ => None,
//         }
//     }

//     pub async fn private_key(&self) -> Result<RsaPrivateKey, SigningKeyError> {
//         Ok(match self {
//             AsymmetricKey::LocalSigner { private, .. } => {
//                 RsaPrivateKey::from_pkcs8_pem(private.resolve()?.expose_secret()).unwrap()
//             }
//             _ => unimplemented!(),
//         })
//     }

//     pub fn public_key(&self) -> Result<RsaPublicKey, SigningKeyError> {
//         Ok(match self {
//             AsymmetricKey::LocalVerifier { public, .. } => {
//                 RsaPublicKey::from_public_key_pem(public)?
//             }
//             AsymmetricKey::LocalSigner { .. } => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
//             AsymmetricKey::CkmsVerifier { .. } => {
//                 let public_key = block_on(async {
//                     let kms_client = cloud_kms_client().await?;

//                     Ok::<_, SigningKeyError>(
//                         kms_client
//                             .projects()
//                             .locations_key_rings_crypto_keys_crypto_key_versions_get_public_key(
//                                 &self.cloud_kms_key_name().unwrap(),
//                             )
//                             .doit()
//                             .await
//                             .map_err(CloudKmsError::from)
//                             .map_err(Box::new)?
//                             .1,
//                     )
//                 })?;

//                 let pem = public_key
//                     .pem
//                     .ok_or(CloudKmsError::MissingPem)
//                     .map_err(Box::new)?;
//                 RsaPublicKey::from_public_key_pem(&pem)?
//             }
//             AsymmetricKey::CkmsSigner { .. } => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
//         })
//     }

//     pub fn as_signer(&self) -> Result<Arc<dyn Signer>, SigningKeyError> {
//         Ok(match self {
//             AsymmetricKey::LocalSigner { private, .. } => {
//                 let private_key =
//                     RsaPrivateKey::from_pkcs8_pem(private.resolve()?.expose_secret()).unwrap();
//                 let signing_key = SigningKey::new(private_key);

//                 Arc::new(LocalSigningKey { signing_key })
//             }
//             AsymmetricKey::CkmsSigner { .. } => Arc::new(CloudKmsSigningKey {
//                 client: block_on(cloud_kms_client())?,
//                 key_name: self.cloud_kms_key_name().unwrap(),
//             }),
//             _ => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
//         })
//     }

//     pub fn as_verifier(&self) -> Result<Arc<dyn Verifier>, SigningKeyError> {
//         Ok(match self {
//             AsymmetricKey::LocalVerifier { public, .. } => {
//                 let verifying_key = VerifyingKey::new(RsaPublicKey::from_public_key_pem(public)?);

//                 Arc::new(LocalVerifyingKey { verifying_key })
//             }
//             AsymmetricKey::CkmsVerifier { .. } => {
//                 let verifying_key = VerifyingKey::new(self.public_key()?);
//                 Arc::new(CloudKmsVerifyingKey { verifying_key })
//             }
//             _ => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
//         })
//     }
// }
