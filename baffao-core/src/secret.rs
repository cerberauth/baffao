//! Secret values (client secrets, tokens, keys).
//!
//! [`SecretString`] redacts itself in `Debug` output and zeroizes its memory on drop.
//! It intentionally does not implement `Serialize`; records that must persist secrets
//! (e.g. sessions, always encrypted before storage) opt in field by field with
//! [`serde_secret`] / [`serde_secret_opt`].

pub use secrecy::{ExposeSecret, SecretString};

/// Creates a [`SecretString`] from anything string-like.
pub fn secret(value: impl Into<String>) -> SecretString {
    SecretString::from(value.into())
}

/// `#[serde(with = "serde_secret")]` for `SecretString` fields of storage records.
pub mod serde_secret {
    use super::{ExposeSecret, SecretString};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the exposed secret.
    pub fn serialize<S: Serializer>(value: &SecretString, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(value.expose_secret())
    }

    /// Deserializes a secret.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
        Ok(SecretString::from(String::deserialize(d)?))
    }
}

/// `#[serde(with = "serde_secret_opt")]` for `Option<SecretString>` fields of storage records.
pub mod serde_secret_opt {
    use super::{ExposeSecret, SecretString};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serializes the exposed secret.
    pub fn serialize<S: Serializer>(value: &Option<SecretString>, s: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => s.serialize_some(v.expose_secret()),
            None => s.serialize_none(),
        }
    }

    /// Deserializes an optional secret.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
        Ok(Option::<String>::deserialize(d)?.map(SecretString::from))
    }
}
