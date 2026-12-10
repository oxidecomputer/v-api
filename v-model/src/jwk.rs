// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
use diesel::{
    AsExpression, FromSqlRow,
    backend::Backend,
    deserialize::{self, FromSql},
    pg::Pg,
    serialize::{self, Output, ToSql},
    sql_types::Jsonb,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A public key in JWK form.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, AsExpression, FromSqlRow,
)]
#[diesel(sql_type = Jsonb)]
#[serde(tag = "kty")]
#[non_exhaustive]
pub enum PublicJwk {
    /// An elliptic curve key as defined by RFC 7518 §6.2
    #[serde(rename = "EC")]
    Ec(EcPublicKey),
}

impl PublicJwk {
    /// A P-384 public key
    pub fn p384(x: [u8; 48], y: [u8; 48]) -> Self {
        Self::Ec(EcPublicKey::P384 { x, y })
    }
}

/// The public half of an elliptic curve key, selected by its `crv` member
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "crv", deny_unknown_fields)]
#[non_exhaustive]
pub enum EcPublicKey {
    #[serde(rename = "P-384")]
    #[non_exhaustive]
    P384 {
        /// The 48 byte x coordinate
        #[serde(with = "base64url_bytes")]
        #[schemars(with = "String")]
        x: [u8; 48],
        /// The 48 byte y coordinate
        #[serde(with = "base64url_bytes")]
        #[schemars(with = "String")]
        y: [u8; 48],
    },
}

/// Encodes fixed size key material as unpadded base64url, as defined by RFC 7515 §2.
pub mod base64url_bytes {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S, const N: usize>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(D::Error::custom)?;

        <[u8; N]>::try_from(decoded.as_slice()).map_err(|_| {
            D::Error::invalid_length(
                decoded.len(),
                &format!("{N} bytes of key material").as_str(),
            )
        })
    }
}

impl ToSql<Jsonb, Pg> for PublicJwk {
    fn to_sql(&self, out: &mut Output<Pg>) -> serialize::Result {
        let value = serde_json::to_value(self)?;
        <serde_json::Value as ToSql<Jsonb, Pg>>::to_sql(&value, &mut out.reborrow())
    }
}

impl FromSql<Jsonb, Pg> for PublicJwk {
    fn from_sql(bytes: <Pg as Backend>::RawValue<'_>) -> deserialize::Result<Self> {
        let value = <serde_json::Value as FromSql<Jsonb, Pg>>::from_sql(bytes)?;
        Ok(serde_json::from_value(value)?)
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};

    use super::{EcPublicKey, PublicJwk};

    const X: [u8; 48] = [7; 48];
    const Y: [u8; 48] = [9; 48];

    fn parse(value: Value) -> Result<PublicJwk, serde_json::Error> {
        serde_json::from_value(value)
    }

    fn jwk() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-384",
            "x": URL_SAFE_NO_PAD.encode(X),
            "y": URL_SAFE_NO_PAD.encode(Y),
        })
    }

    #[test]
    fn serializes_as_an_rfc_7518_jwk() {
        let serialized = serde_json::to_value(PublicJwk::p384(X, Y)).unwrap();

        assert_eq!(jwk(), serialized);
        assert_eq!(PublicJwk::p384(X, Y), parse(serialized).unwrap());
    }

    /// Members may arrive in any order, as JSON objects are unordered
    #[test]
    fn selects_the_key_by_type_and_curve() {
        let jwk = parse(json!({
            "y": URL_SAFE_NO_PAD.encode(Y),
            "x": URL_SAFE_NO_PAD.encode(X),
            "crv": "P-384",
            "kty": "EC",
        }))
        .unwrap();

        match jwk {
            PublicJwk::Ec(EcPublicKey::P384 { x, y }) => {
                assert_eq!(X, x);
                assert_eq!(Y, y);
            }
        }
    }

    /// Unknown members are refused, which is what keeps a private key out of storage
    #[test]
    fn refuses_unknown_members() {
        for (member, value) in [
            ("d", json!(URL_SAFE_NO_PAD.encode(X))),
            ("x5c", json!(["certificate"])),
            ("use", json!("sig")),
        ] {
            let mut jwk = jwk();
            jwk[member] = value;
            assert!(parse(jwk).is_err(), "accepted a key with {member}");
        }
    }

    #[test]
    fn refuses_unsupported_key_types_and_curves() {
        for (kty, crv) in [
            ("EC", "P-256"),
            ("EC", "P-521"),
            ("RSA", "P-384"),
            ("OKP", "Ed25519"),
        ] {
            let mut jwk = jwk();
            jwk["kty"] = json!(kty);
            jwk["crv"] = json!(crv);
            assert!(parse(jwk).is_err(), "accepted kty {kty} with crv {crv}");
        }

        let mut jwk = jwk();
        jwk.as_object_mut().unwrap().remove("kty");
        assert!(parse(jwk).is_err());
    }

    #[test]
    fn refuses_coordinates_that_are_not_48_bytes() {
        for length in [32, 47, 49] {
            for member in ["x", "y"] {
                let mut jwk = jwk();
                jwk[member] = json!(URL_SAFE_NO_PAD.encode(vec![7; length]));
                assert!(parse(jwk).is_err(), "accepted a {length} byte {member}");
            }
        }
    }

    /// JWK members are unpadded base64url, so padded or standard base64 is refused
    #[test]
    fn refuses_other_base64_encodings() {
        let padded = format!("{}=", URL_SAFE_NO_PAD.encode([7; 47]));
        let standard = base64::engine::general_purpose::STANDARD.encode([0xfb; 48]);

        for x in [padded, standard] {
            let mut jwk = jwk();
            jwk["x"] = json!(x);
            assert!(parse(jwk).is_err(), "accepted {x}");
        }
    }
}
