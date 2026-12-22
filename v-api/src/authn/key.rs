// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use hex::FromHexError;
use rand::Rng as _;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use thiserror::Error;
use tracing::instrument;
use uuid::Uuid;

use crate::authn::{Sign, Verify};

use super::SigningKeyError;

/// The number of bytes in the id that begins every key
const KEY_ID_LEN: usize = 16;

/// The number of random bytes in short lived keys
pub const NONCE_SECRET_LEN: usize = 8;

/// The number of random bytes in long lived keys
pub const KEY_SECRET_LEN: usize = 24;

pub struct RawKey {
    clear: SecretSlice<u8>,
}

#[derive(Debug, Error)]
pub enum ApiKeyError {
    #[error("Failed to decode component: {0}")]
    Decode(#[from] FromHexError),
    #[error("Failed to parse API key")]
    FailedToParse,
    #[error("Signature is malformed: {0}")]
    MalformedSignature(#[from] rsa::signature::Error),
    #[error("Failed to sign API key: {0}")]
    Signing(SigningKeyError),
    #[error("Failed to verify API key")]
    Verify,
}

impl RawKey {
    // Generate a new API key
    pub fn generate<const N: usize>(id: &Uuid) -> Self {
        // Generate random data to extend the token id with
        let mut token_raw = [0; N];
        rand::rng().fill_bytes(&mut token_raw);

        let mut clear = id.as_bytes().to_vec();
        clear.append(&mut token_raw.to_vec());

        Self {
            clear: clear.into(),
        }
    }

    /// Decodes a hex encoded key that was generated with N random bytes. Any
    /// other length is refused so that arbitrary input is never trusted.
    pub fn decode<const N: usize>(value: &str) -> Result<Self, ApiKeyError> {
        let decoded = hex::decode(value)?;

        if decoded.len() == KEY_ID_LEN + N {
            Ok(RawKey {
                clear: decoded.into(),
            })
        } else {
            tracing::debug!(len = ?decoded.len(), "API key has an unexpected length");
            Err(ApiKeyError::FailedToParse)
        }
    }

    pub fn id(&self) -> &[u8] {
        &self.clear.expose_secret()[0..KEY_ID_LEN]
    }

    #[instrument(name = "RawKey::sign", skip_all)]
    pub async fn sign(self, signer: &dyn Sign) -> Result<SignedKey, ApiKeyError> {
        let signature = hex::encode(
            signer
                .sign(self.clear.expose_secret())
                .await
                .map_err(ApiKeyError::Signing)?,
        );
        Ok(SignedKey::new(
            hex::encode(self.clear.expose_secret()).into(),
            signature,
        ))
    }

    pub fn verify<T>(&self, verifier: &T, signature: &[u8]) -> Result<(), ApiKeyError>
    where
        T: Verify,
    {
        let signature = hex::decode(signature)?;
        if verifier
            .verify(self.clear.expose_secret(), &signature)
            .verified
        {
            return Ok(());
        }

        Err(ApiKeyError::Verify)
    }

    pub fn expose_secret(&self) -> &[u8] {
        self.clear.expose_secret()
    }
}

pub struct SignedKey {
    key: SecretString,
    signature: String,
}

impl SignedKey {
    fn new(key: SecretString, signature: String) -> Self {
        Self { key, signature }
    }

    pub fn key(self) -> SecretString {
        self.key
    }

    pub fn signature(&self) -> &str {
        &self.signature
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use std::sync::Arc;
    use uuid::Uuid;

    use super::{KEY_SECRET_LEN, NONCE_SECRET_LEN, RawKey};
    use crate::{
        authn::{VerificationResult, Verify},
        util::tests::{MockKey, mock_key},
    };

    struct TestVerifier {
        verifier: Arc<dyn Verify>,
    }

    impl Verify for TestVerifier {
        fn verify(&self, message: &[u8], signature: &[u8]) -> VerificationResult {
            self.verifier.verify(message, signature)
        }
    }

    #[tokio::test]
    async fn test_verifies_signature() {
        let id = Uuid::new_v4();
        let MockKey { signer, verifier } = mock_key("test");
        let signer = signer.resolve_signer(None).unwrap();
        let verifier = TestVerifier {
            verifier: Arc::new(verifier.resolve_verifier(None).await.unwrap()),
        };

        let raw = RawKey::generate::<NONCE_SECRET_LEN>(&id);
        let signed = raw.sign(&signer).await.unwrap();

        let raw2 = RawKey::decode::<NONCE_SECRET_LEN>(signed.key.expose_secret()).unwrap();

        assert_eq!(
            (),
            raw2.verify(&verifier, signed.signature.as_bytes()).unwrap()
        )
    }

    #[tokio::test]
    async fn test_generates_signatures() {
        let id = Uuid::new_v4();
        let MockKey { signer, .. } = mock_key("test");
        let signer = signer.resolve_signer(None).unwrap();

        let raw1 = RawKey::generate::<NONCE_SECRET_LEN>(&id);
        let signed1 = raw1.sign(&signer).await.unwrap();

        let raw2 = RawKey::generate::<NONCE_SECRET_LEN>(&id);
        let signed2 = raw2.sign(&signer).await.unwrap();

        assert_ne!(signed1.signature(), signed2.signature())
    }

    /// A key only decodes at the length it was generated with.
    #[test]
    fn test_decodes_only_the_generated_length() {
        let id = Uuid::new_v4();
        let short = hex::encode(RawKey::generate::<NONCE_SECRET_LEN>(&id).expose_secret());
        let long = hex::encode(RawKey::generate::<KEY_SECRET_LEN>(&id).expose_secret());

        assert!(RawKey::decode::<NONCE_SECRET_LEN>(&short).is_ok());
        assert!(RawKey::decode::<KEY_SECRET_LEN>(&long).is_ok());
        assert!(RawKey::decode::<NONCE_SECRET_LEN>(&long).is_err());
        assert!(RawKey::decode::<KEY_SECRET_LEN>(&short).is_err());

        for len in [17, 23, 25, 39, 41, 256] {
            let encoded = hex::encode(vec![0; len]);
            assert!(
                RawKey::decode::<NONCE_SECRET_LEN>(&encoded).is_err(),
                "{len}"
            );
            assert!(RawKey::decode::<KEY_SECRET_LEN>(&encoded).is_err(), "{len}");
        }
    }
}
