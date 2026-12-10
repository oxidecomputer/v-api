// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::executor::block_on;
use jsonwebtoken::jwk::{
    AlgorithmParameters, CommonParameters, Jwk, KeyAlgorithm, PublicKeyUse, RSAKeyParameters,
    RSAKeyType,
};
use newtype_uuid::TypedUuid;
use partial_struct::partial;
use rsa::{
    PrivateKey, PublicKey,
    pkcs1v15::{SigningKey, VerifyingKey},
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Visitor},
};
use std::path::{Path, PathBuf};
use thiserror::Error;
use v_api_param::{ParamResolutionError, Raw, SerializedParam, StringParam};
use v_model::OAuthClientId;

use crate::{
    authn::{
        CloudKmsError, CloudKmsSigningKey, CloudKmsVerifyingKey, LocalSigningKey,
        LocalVerifyingKey, Signer, SignerKey, SigningKeyError, Verifier,
    },
    util::cloud_kms_client,
};

#[derive(Debug, Error)]
pub enum AppConfigError {
    #[error("Encountered invalid log format.")]
    InvalidLogFormatVariant,
}

#[derive(Debug, Default)]
pub enum ServerLogFormat {
    #[default]
    Json,
    Pretty,
}

impl<'de> Deserialize<'de> for ServerLogFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ExternalId;

        impl<'de> Visitor<'de> for ExternalId {
            type Value = ServerLogFormat;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("string")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "json" => Ok(Self::Value::Json),
                    "pretty" => Ok(Self::Value::Pretty),
                    _ => Err(de::Error::custom(AppConfigError::InvalidLogFormatVariant)),
                }
            }
        }

        deserializer.deserialize_any(ExternalId)
    }
}

#[derive(Debug, Deserialize)]
pub struct JwtConfig {
    pub default_expiration: i64,
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            default_expiration: 3600,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AsymmetricKey {
    LocalVerifier {
        kid: String,
        public: StringParam,
    },
    LocalSigner {
        kid: String,
        private: StringParam,
    },
    CkmsVerifier {
        kid: StringParam,
        version: u16,
        key: StringParam,
        keyring: StringParam,
        location: StringParam,
        project: StringParam,
    },
    CkmsSigner {
        kid: StringParam,
        version: u16,
        key: StringParam,
        keyring: StringParam,
        location: StringParam,
        project: StringParam,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolvedAsymmetricKey {
    LocalVerifier {
        kid: String,
        public: StringParam,
    },
    LocalSigner {
        kid: String,
        private: StringParam,
    },
    CkmsVerifier {
        kid: String,
        version: u16,
        key: String,
        keyring: String,
        location: String,
        project: String,
    },
    CkmsSigner {
        kid: String,
        version: u16,
        key: String,
        keyring: String,
        location: String,
        project: String,
    },
}

impl AsymmetricKey {
    pub fn resolve(self, base: Option<&Path>) -> Result<ResolvedAsymmetricKey, SigningKeyError> {
        Ok(match self {
            Self::LocalVerifier { kid, public } => {
                ResolvedAsymmetricKey::LocalVerifier { kid, public }
            }
            Self::LocalSigner { kid, private } => {
                ResolvedAsymmetricKey::LocalSigner { kid, private }
            }
            Self::CkmsVerifier {
                kid,
                version,
                key,
                keyring,
                location,
                project,
            } => ResolvedAsymmetricKey::CkmsVerifier {
                kid: kid.resolve(base)?.expose_secret().to_string(),
                version,
                key: key.resolve(base)?.expose_secret().to_string(),
                keyring: keyring.resolve(base)?.expose_secret().to_string(),
                location: location.resolve(base)?.expose_secret().to_string(),
                project: project.resolve(base)?.expose_secret().to_string(),
            },
            Self::CkmsSigner {
                kid,
                version,
                key,
                keyring,
                location,
                project,
            } => ResolvedAsymmetricKey::CkmsSigner {
                kid: kid.resolve(base)?.expose_secret().to_string(),
                version,
                key: key.resolve(base)?.expose_secret().to_string(),
                keyring: keyring.resolve(base)?.expose_secret().to_string(),
                location: location.resolve(base)?.expose_secret().to_string(),
                project: project.resolve(base)?.expose_secret().to_string(),
            },
        })
    }
}

impl ResolvedAsymmetricKey {
    pub fn kid(&self) -> &str {
        match self {
            Self::LocalVerifier { kid, .. } => kid,
            Self::LocalSigner { kid, .. } => kid,
            Self::CkmsVerifier { kid, .. } => kid,
            Self::CkmsSigner { kid, .. } => kid,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct SpecConfig {
    pub title: String,
    pub description: String,
    pub contact_url: String,
    pub contact_email: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Deserialize)]
pub struct AuthnProviders {
    pub oauth: OAuthProviders,
}

#[derive(Debug, Deserialize)]
pub struct SendGridConfig {
    pub from: String,
    pub key: StringParam,
}

#[derive(Debug, Deserialize)]
pub struct OAuthProviders {
    pub github: Option<OAuthConfig>,
    pub google: Option<OAuthConfig>,
    pub zendesk: Option<OAuthConfig>,
}

#[partial(ResolvedOAuthConfig)]
#[derive(Clone, Debug, Deserialize)]
pub struct OAuthConfig {
    #[partial(ResolvedOAuthConfig(retype = Option<ResolvedOAuthDeviceConfig>))]
    pub device: Option<OAuthDeviceConfig>,
    #[partial(ResolvedOAuthConfig(retype = Option<ResolvedOAuthWebConfig>))]
    pub web: Option<OAuthWebConfig>,
    #[partial(ResolvedOAuthConfig(retype = Option<ResolvedOAuthWebProxyConfig>))]
    pub proxy_web: Option<OAuthWebProxyConfig>,
}

#[partial(ResolvedOAuthDeviceConfig)]
#[derive(Clone, Debug, Deserialize)]
pub struct OAuthDeviceConfig {
    #[partial(ResolvedOAuthDeviceConfig(retype = TypedUuid<OAuthClientId>))]
    pub client_id: SerializedParam<TypedUuid<OAuthClientId>, Raw>,
    #[partial(ResolvedOAuthDeviceConfig(retype = String))]
    pub remote_client_id: StringParam,
    #[partial(ResolvedOAuthDeviceConfig(retype = SecretString))]
    pub remote_client_secret: StringParam,
}

#[partial(ResolvedOAuthWebConfig)]
#[derive(Clone, Debug, Deserialize)]
pub struct OAuthWebConfig {
    #[partial(ResolvedOAuthWebConfig(retype = String))]
    pub remote_client_id: StringParam,
    #[partial(ResolvedOAuthWebConfig(retype = SecretString))]
    pub remote_client_secret: StringParam,
}

#[partial(ResolvedOAuthWebProxyConfig)]
#[derive(Clone, Debug, Deserialize)]
pub struct OAuthWebProxyConfig {
    pub client_id: TypedUuid<OAuthClientId>,
    pub redirect_uri: String,
    pub proxy_port: u16,
}

impl OAuthConfig {
    pub fn resolve(
        &self,
        base: Option<&Path>,
    ) -> Result<ResolvedOAuthConfig, ParamResolutionError> {
        let device = self.device.as_ref().map(|d| d.resolve(base)).transpose()?;
        let web = self.web.as_ref().map(|w| w.resolve(base)).transpose()?;
        let proxy_web = self
            .proxy_web
            .as_ref()
            .map(|p| p.resolve(base))
            .transpose()?;
        Ok(ResolvedOAuthConfig {
            device,
            web,
            proxy_web,
        })
    }
}
impl OAuthDeviceConfig {
    pub fn resolve(
        &self,
        base: Option<&Path>,
    ) -> Result<ResolvedOAuthDeviceConfig, ParamResolutionError> {
        let remote_client_secret = self.remote_client_secret.resolve(base)?;
        Ok(ResolvedOAuthDeviceConfig {
            client_id: self.client_id.resolve(base)?,
            remote_client_id: self
                .remote_client_id
                .resolve(base)?
                .expose_secret()
                .to_string(),
            remote_client_secret,
        })
    }
}
impl OAuthWebConfig {
    pub fn resolve(
        &self,
        base: Option<&Path>,
    ) -> Result<ResolvedOAuthWebConfig, ParamResolutionError> {
        let remote_client_secret = self.remote_client_secret.resolve(base)?;
        Ok(ResolvedOAuthWebConfig {
            remote_client_id: self
                .remote_client_id
                .resolve(base)?
                .expose_secret()
                .to_string(),
            remote_client_secret,
        })
    }
}
impl OAuthWebProxyConfig {
    pub fn resolve(
        &self,
        _base: Option<&Path>,
    ) -> Result<ResolvedOAuthWebProxyConfig, ParamResolutionError> {
        Ok(ResolvedOAuthWebProxyConfig {
            client_id: self.client_id,
            redirect_uri: self.redirect_uri.clone(),
            proxy_port: self.proxy_port,
        })
    }
}

impl ResolvedAsymmetricKey {
    pub fn resolve_signer(&self, path: Option<&Path>) -> Result<Signer, SigningKeyError> {
        Ok(Signer::new(
            self.kid().to_string(),
            match self {
                Self::LocalSigner { private, .. } => {
                    let private_key =
                        PrivateKey::from_pkcs8_pem(private.resolve(path)?.expose_secret())
                            .map_err(SigningKeyError::InvalidPrivateKey)?;
                    let signing_key = SigningKey::new(private_key);
                    SignerKey::Local(LocalSigningKey::new(signing_key))
                }
                Self::CkmsSigner { .. } => SignerKey::Ckms(CloudKmsSigningKey::new(
                    block_on(cloud_kms_client())?,
                    self.cloud_kms_key_name().unwrap(),
                )),
                _ => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
            },
        ))
    }

    pub async fn resolve_verifier(&self, path: Option<&Path>) -> Result<Verifier, SigningKeyError> {
        Ok(match self {
            Self::LocalVerifier { .. } => Verifier::Local(LocalVerifyingKey::new(
                VerifyingKey::new(self.public_key(path)?),
            )),
            Self::CkmsVerifier { .. } => Verifier::Ckms(CloudKmsVerifyingKey::new(
                VerifyingKey::new(self.public_key(path)?),
            )),
            _ => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
        })
    }

    pub fn resolve_jwk(&self, path: Option<&Path>) -> Result<Jwk, SigningKeyError> {
        let key_id = self.kid();
        let public_key = self.public_key(path)?;

        Ok(Jwk {
            common: CommonParameters {
                public_key_use: Some(PublicKeyUse::Signature),
                key_operations: None,
                key_algorithm: Some(KeyAlgorithm::RS256),
                key_id: Some(key_id.to_string()),
                x509_chain: None,
                x509_sha1_fingerprint: None,
                x509_sha256_fingerprint: None,
                x509_url: None,
            },
            algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
                key_type: RSAKeyType::RSA,
                n: URL_SAFE_NO_PAD.encode(public_key.n().to_be_bytes_trimmed_vartime()),
                e: URL_SAFE_NO_PAD.encode(public_key.e().to_be_bytes_trimmed_vartime()),
            }),
        })
    }

    fn public_key(&self, path: Option<&Path>) -> Result<PublicKey, SigningKeyError> {
        Ok(match self {
            Self::LocalVerifier { public, .. } => {
                PublicKey::from_public_key_pem(public.resolve(path)?.expose_secret())?
            }
            Self::CkmsVerifier { .. } => {
                let public_key = block_on(async {
                    let kms_client = cloud_kms_client().await?;

                    Ok::<_, SigningKeyError>(
                        kms_client
                            .projects()
                            .locations_key_rings_crypto_keys_crypto_key_versions_get_public_key(
                                &self.cloud_kms_key_name().unwrap(),
                            )
                            .doit()
                            .await
                            .map_err(CloudKmsError::from)
                            .map_err(Box::new)?
                            .1,
                    )
                })?;

                let pem = public_key
                    .pem
                    .ok_or(CloudKmsError::MissingPem)
                    .map_err(Box::new)?;
                PublicKey::from_public_key_pem(&pem)?
            }
            _ => Err(SigningKeyError::KeyDoesNotSupportFunction)?,
        })
    }

    fn cloud_kms_key_name(&self) -> Option<String> {
        match self {
            Self::CkmsSigner {
                version,
                key,
                keyring,
                location,
                project,
                ..
            } => Some(format!(
                "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}/cryptoKeyVersions/{}",
                project, location, keyring, key, version
            )),
            Self::CkmsVerifier {
                version,
                key,
                keyring,
                location,
                project,
                ..
            } => Some(format!(
                "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}/cryptoKeyVersions/{}",
                project, location, keyring, key, version
            )),
            _ => None,
        }
    }
}

/// Limits that apply to the client credentials grant
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct ClientCredentialsConfig {
    /// How long an access token issued to a service account remains valid, in seconds
    pub token_expiration: i64,
    /// The largest allowed number of seconds between now and the expiration of a client
    /// assertion. This keeps assertions from being used as long lived credentials, and bounds how
    /// long their jti must be remembered.
    pub max_assertion_lifetime: i64,
}

impl Default for ClientCredentialsConfig {
    fn default() -> Self {
        Self {
            token_expiration: 3600,
            max_assertion_lifetime: 300,
        }
    }
}
