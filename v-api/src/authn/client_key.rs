// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, de::Error as _};
use sha2::{Digest, Sha256};
use thiserror::Error;
use v_model::jwk::{EcPublicKey, PublicJwk};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClientKeyError {
    #[error("Only P-384 keys are accepted")]
    UnsupportedKey,
}

/// A public key in JWK form.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SubmittedJwk {
    kty: KeyType,
    crv: Curve,
    /// The 48 byte x coordinate in unpadded base64url
    #[serde(with = "v_model::jwk::base64url_bytes")]
    #[schemars(with = "String")]
    x: [u8; 48],
    /// The 48 byte y coordinate in unpadded base64url
    #[serde(with = "v_model::jwk::base64url_bytes")]
    #[schemars(with = "String")]
    y: [u8; 48],
    #[serde(rename = "use")]
    key_use: KeyUse,
    /// Optional, as RFC 7517 §4.3 advises against using it alongside `use`. When it is present it
    /// must agree with `use`, which for a public signing key means exactly `["verify"]`.
    key_ops: Option<[KeyOperation; 1]>,
    alg: KeyAlgorithm,

    // These are fields that are strictly rejected. Per RFC 7517 §4 we understand their contents,
    // but we are not willing to accept them. A caller sending them implies that they are
    // misunderstanding the intent of this key pair.
    #[serde(rename = "d")]
    #[schemars(skip)]
    _private_key: Option<PrivateKeyMember>,
    #[serde(rename = "x5c")]
    #[schemars(skip)]
    _x5c: Option<CertificateMember>,
    #[serde(rename = "x5u")]
    #[schemars(skip)]
    _x5u: Option<CertificateMember>,
    #[serde(rename = "x5t")]
    #[schemars(skip)]
    _x5t: Option<CertificateMember>,
    #[serde(rename = "x5t#S256")]
    #[schemars(skip)]
    _x5t_s256: Option<CertificateMember>,
}

/// The elliptic curve key type from RFC 7518 §6.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum KeyType {
    #[serde(rename = "EC")]
    Ec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum Curve {
    #[serde(rename = "P-384")]
    P384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum KeyUse {
    #[serde(rename = "sig")]
    Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum KeyOperation {
    #[serde(rename = "verify")]
    Verify,
}

/// The algorithm a key is used with. RFC 7518 §3.4 defines `ES384` as ECDSA over P-384 with
/// SHA-384.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum KeyAlgorithm {
    ES384,
}

/// Stands in for the `d` member (private key material). It is not allowed.
#[derive(Debug, Clone)]
struct PrivateKeyMember;

impl<'de> Deserialize<'de> for PrivateKeyMember {
    fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Err(D::Error::custom(
            "private key material must never be submitted",
        ))
    }
}

/// Stands in for the certificate members. None of them are allowed.
#[derive(Debug, Clone)]
struct CertificateMember;

impl<'de> Deserialize<'de> for CertificateMember {
    fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Err(D::Error::custom("certificate members are not supported"))
    }
}

impl SubmittedJwk {
    pub fn into_public_jwk(self) -> PublicJwk {
        // These fields have been verified during deserialization, ensuring that the key is of a
        // supported form and can be transformed into a PublicJwk
        let SubmittedJwk {
            kty: KeyType::Ec,
            crv: Curve::P384,
            x,
            y,
            key_use: KeyUse::Signature,
            key_ops: None | Some([KeyOperation::Verify]),
            alg: KeyAlgorithm::ES384,
            ..
        } = self;

        PublicJwk::p384(x, y)
    }
}

/// The RFC 7638 §3 thumbprint of a public key.
pub trait JwkThumbprint {
    fn thumbprint(&self) -> Result<String, ClientKeyError>;
}

impl JwkThumbprint for PublicJwk {
    fn thumbprint(&self) -> Result<String, ClientKeyError> {
        // RFC 7638 §3 hashes the required members of a key in lexicographic order with no
        // whitespace. RFC 7638 §3.2 defines the required members of an EC key as crv, kty, x, and y.
        match self {
            PublicJwk::Ec(EcPublicKey::P384 { x, y, .. }) => {
                let canonical = format!(
                    r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#,
                    URL_SAFE_NO_PAD.encode(x),
                    URL_SAFE_NO_PAD.encode(y)
                );
                Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
            }
            _ => Err(ClientKeyError::UnsupportedKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{JwkThumbprint, SubmittedJwk};

    /// A P-384 public key generated with OpenSSL
    const X: &str = "Ua0xGvwgbhELTds9y9PgeM5pE4vrjw0XDdKUTF0I8K0LXOiA2PG_-rTJWNIM7Y3p";
    const Y: &str = "fMxhC5YOdDmjnIEuM5tTdFAg_DZZt-gqY2ViwECwODQL0KmJyUSAnsNialnlOpJl";

    fn valid() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-384",
            "x": X,
            "y": Y,
            "use": "sig",
            "key_ops": ["verify"],
            "alg": "ES384",
        })
    }

    fn submit(jwk: Value) -> Result<SubmittedJwk, serde_json::Error> {
        serde_json::from_value(jwk)
    }

    fn with(member: &str, value: Value) -> Value {
        let mut jwk = valid();
        jwk[member] = value;
        jwk
    }

    #[test]
    fn accepts_a_p384_signing_key() {
        assert!(submit(valid()).is_ok());
    }

    /// `key_ops` may be left out, since `use` already says the key verifies signatures
    #[test]
    fn accepts_a_key_without_key_ops() {
        let mut jwk = valid();
        jwk.as_object_mut().unwrap().remove("key_ops");

        assert_eq!(
            submit(valid()).unwrap().into_public_jwk(),
            submit(jwk).unwrap().into_public_jwk()
        );
    }

    /// Every member the policy describes must be present
    #[test]
    fn refuses_keys_missing_a_required_member() {
        for member in ["kty", "crv", "x", "y", "use", "alg"] {
            let mut jwk = valid();
            jwk.as_object_mut().unwrap().remove(member);
            assert!(submit(jwk).is_err(), "accepted a key without {member}");
        }
    }

    #[test]
    fn refuses_values_outside_the_policy() {
        for (member, value) in [
            ("kty", json!("OKP")),
            ("kty", json!("ec")),
            ("crv", json!("P-256")),
            ("crv", json!("Ed25519")),
            ("use", json!("enc")),
            ("key_ops", json!(["sign"])),
            ("key_ops", json!(["verify", "sign"])),
            ("key_ops", json!([])),
            ("alg", json!("RS256")),
            ("alg", json!("ES256")),
            ("alg", json!("EdDSA")),
        ] {
            assert!(
                submit(with(member, value.clone())).is_err(),
                "accepted {member} {value}"
            );
        }
    }

    /// A client supplied key id and members without rules are ignored rather than refused
    #[test]
    fn ignores_kid_and_unknown_members() {
        let mut jwk = with("kid", json!("chosen-by-client"));
        jwk["ext"] = json!(true);

        assert_eq!(
            submit(valid()).unwrap().into_public_jwk(),
            submit(jwk).unwrap().into_public_jwk()
        );
    }

    /// A submitted private key is refused, and the refusal says why
    #[test]
    fn refuses_private_key_material() {
        let err = submit(with("d", json!(X))).unwrap_err();
        assert!(err.to_string().contains("private key"), "{err}");
    }

    #[test]
    fn refuses_certificate_members() {
        for member in ["x5c", "x5u", "x5t", "x5t#S256"] {
            let err = submit(with(member, json!("value"))).unwrap_err();
            assert!(err.to_string().contains("certificate"), "{member} {err}");
        }
    }

    #[test]
    fn refuses_public_keys_that_are_not_48_bytes_of_unpadded_base64url() {
        for x in [json!(format!("{X}=")), json!("AAAA"), json!("not base64!")] {
            assert!(submit(with("x", x.clone())).is_err(), "accepted x {x}");
        }
    }

    /// The thumbprint of the example key, computed independently of this module
    #[test]
    fn computes_the_rfc_7638_thumbprint() {
        assert_eq!(
            "0LFInYhzdaJiuYYGUJ2OAqhdQQ6B1Mdx7iF0nPhjt60",
            submit(valid())
                .unwrap()
                .into_public_jwk()
                .thumbprint()
                .unwrap()
        );
    }
}
