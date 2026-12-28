//! Cryptographic helpers: randomness, hashing, constant-time comparison, HMAC and
//! authenticated encryption of records at rest.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Fills `buf` from the operating system CSPRNG.
///
/// # Panics
/// Panics if the operating system RNG is unavailable: continuing without secure
/// randomness would silently weaken every security property of the backend.
pub fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("operating system random number generator unavailable");
}

/// Returns `bytes` random bytes encoded as base64url without padding.
///
/// `random_token(32)` gives 256 bits of entropy (43 characters).
pub fn random_token(bytes: usize) -> String {
    let mut buf = Zeroizing::new(vec![0u8; bytes]);
    fill_random(&mut buf);
    b64url_encode(&buf)
}

/// Base64url (no padding) encoding.
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Base64url (no padding) decoding.
pub fn b64url_decode(data: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(data).map_err(|_| Error::Crypto("invalid base64url".into()))
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Hash of an identifier suitable for storage keys and logs (base64url SHA-256).
///
/// Session identifiers are never used verbatim as storage keys, so a storage dump does
/// not reveal usable session cookies.
pub fn id_hash(id: &str) -> String {
    b64url_encode(&sha256(id.as_bytes()))
}

/// Constant-time equality.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// HMAC-SHA-256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

const RECORD_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

// The cipher and MAC states hold key material: fail the build if a dependency change
// stops wiping them on drop.
const _: () = {
    const fn zeroized_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    zeroized_on_drop::<XChaCha20Poly1305>();
    zeroized_on_drop::<Sha256>(); // inner state of HMAC-SHA-256
};

/// A named 256-bit encryption key.
pub struct EncryptionKey {
    id: String,
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionKey").field("id", &self.id).finish_non_exhaustive()
    }
}

impl EncryptionKey {
    /// Creates a key. `id` must be 1–32 characters of `[A-Za-z0-9_-]`.
    pub fn new(id: impl Into<String>, key: [u8; 32]) -> Result<Self> {
        let id = id.into();
        let valid =
            !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(Error::Config(format!("invalid encryption key id {id:?}")));
        }
        Ok(Self { id, key: Zeroizing::new(key) })
    }

    /// Generates a random key.
    pub fn generate(id: impl Into<String>) -> Result<Self> {
        let mut key = [0u8; 32];
        fill_random(&mut key);
        let k = Self::new(id, key);
        zeroize::Zeroize::zeroize(&mut key);
        k
    }

    /// Key identifier.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// Set of encryption keys with one primary key, supporting rotation.
///
/// New records are always encrypted with the primary (first) key; older keys are kept
/// for decryption only. Records are encrypted with XChaCha20-Poly1305 (random 192-bit
/// nonces) and bound to caller-supplied associated data (typically the storage key), so
/// a ciphertext cannot be replayed under another key.
///
/// Record layout: `version(1) | kid_len(1) | kid | nonce(24) | ciphertext+tag`.
pub struct KeyRing {
    keys: Vec<EncryptionKey>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing").field("key_ids", &self.keys.iter().map(|k| k.id()).collect::<Vec<_>>()).finish()
    }
}

impl KeyRing {
    /// Creates a key ring; the first key is the primary key.
    pub fn new(keys: Vec<EncryptionKey>) -> Result<Self> {
        if keys.is_empty() {
            return Err(Error::Config("at least one encryption key is required".into()));
        }
        for (i, k) in keys.iter().enumerate() {
            if keys[..i].iter().any(|o| o.id == k.id) {
                return Err(Error::Config(format!("duplicate encryption key id {:?}", k.id)));
            }
        }
        Ok(Self { keys })
    }

    /// Creates a key ring with a single random key. Records do not survive a restart.
    pub fn ephemeral() -> Self {
        Self { keys: vec![EncryptionKey::generate("ephemeral").expect("valid id")] }
    }

    /// Parses `kid1:base64key,kid2:base64key` (standard or url-safe base64 of 32 bytes).
    /// The first entry is the primary key.
    pub fn parse(spec: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for entry in spec.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()) {
            let (id, b64) =
                entry.split_once(':').ok_or_else(|| Error::Config("encryption keys must be `id:base64key`".into()))?;
            let raw = Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .or_else(|_| URL_SAFE_NO_PAD.decode(b64.trim_end_matches('=')))
                    .map_err(|_| Error::Config(format!("encryption key {id:?} is not valid base64")))?,
            );
            let key: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| Error::Config(format!("encryption key {id:?} must be exactly 32 bytes")))?;
            keys.push(EncryptionKey::new(id, key)?);
        }
        Self::new(keys)
    }

    /// Identifier of the primary key.
    pub fn primary_id(&self) -> &str {
        self.keys[0].id()
    }

    /// Encrypts `plaintext` with the primary key, binding it to `aad`.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let key = &self.keys[0];
        let cipher = XChaCha20Poly1305::new((&*key.key).into());
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce);
        let ct = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
            .map_err(|_| Error::Crypto("encryption failed".into()))?;
        let mut out = Vec::with_capacity(2 + key.id.len() + NONCE_LEN + ct.len());
        out.push(RECORD_VERSION);
        out.push(key.id.len() as u8);
        out.extend_from_slice(key.id.as_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a record produced by [`KeyRing::encrypt`] with any known key.
    pub fn decrypt(&self, record: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bad = || Error::Crypto("invalid or tampered record".into());
        let (&version, rest) = record.split_first().ok_or_else(bad)?;
        if version != RECORD_VERSION {
            return Err(bad());
        }
        let (&kid_len, rest) = rest.split_first().ok_or_else(bad)?;
        let kid_len = kid_len as usize;
        let (kid, rest) = rest.split_at_checked(kid_len).ok_or_else(bad)?;
        let (nonce, ct) = rest.split_first_chunk::<NONCE_LEN>().ok_or_else(bad)?;
        let key = self
            .keys
            .iter()
            .find(|k| k.id.as_bytes() == kid)
            .ok_or_else(|| Error::Crypto("record encrypted with unknown key".into()))?;
        let cipher = XChaCha20Poly1305::new((&*key.key).into());
        cipher.decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad }).map(Zeroizing::new).map_err(|_| bad())
    }

    /// Derives a 256-bit sub-key for `label` from the primary key (HMAC-SHA-256).
    ///
    /// Rotating the primary key rotates every derived key.
    pub fn derive_key(&self, label: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hmac_sha256(self.keys[0].key.as_ref(), label.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_tokens_are_unique_and_long() {
        let a = random_token(32);
        let b = random_token(32);
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }

    /// Values produced by earlier releases: stored records and tokens must stay valid across
    /// crypto dependency upgrades, as replicas on both versions share one store.
    #[test]
    fn stable_output_across_releases() {
        let hex = |s: &str| -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        // The key as operators configure it (32 bytes of 0x07).
        let ring = KeyRing::parse("k1:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=").unwrap();
        let record =
            hex("01026b31fa8f7336969bb069b8aa96df063b8e0cc9684f240008d556e88437c4388f8e65b3b3fa0114a9f4e47a884a2bb0");
        assert_eq!(&ring.decrypt(&record, b"key-1").unwrap()[..], b"hello");
        assert_eq!(
            ring.derive_key("data")[..],
            hex("21bbc9a314d4aaecde6711d51bdda95e5f04eb117f43e59777d3c11e539f5203")
        );
        assert_eq!(sha256(b"data")[..], hex("3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7"));
    }

    #[test]
    fn truncated_records_are_rejected() {
        let ring = KeyRing::ephemeral();
        let record = ring.encrypt(b"hello", b"aad").unwrap();
        for len in 0..record.len() {
            assert!(ring.decrypt(&record[..len], b"aad").is_err(), "length {len}");
        }
    }

    #[test]
    fn keyring_roundtrip_and_aad_binding() {
        let ring = KeyRing::ephemeral();
        let ct = ring.encrypt(b"hello", b"key-1").unwrap();
        assert_eq!(&ring.decrypt(&ct, b"key-1").unwrap()[..], b"hello");
        assert!(ring.decrypt(&ct, b"key-2").is_err());
        let mut tampered = ct.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(ring.decrypt(&tampered, b"key-1").is_err());
    }

    #[test]
    fn keyring_rotation() {
        let k1 = b64url_encode(&[1u8; 32]);
        let k2 = b64url_encode(&[2u8; 32]);
        let old = KeyRing::parse(&format!("k1:{k1}")).unwrap();
        let ct = old.encrypt(b"data", b"aad").unwrap();
        let rotated = KeyRing::parse(&format!("k2:{k2},k1:{k1}")).unwrap();
        assert_eq!(rotated.primary_id(), "k2");
        assert_eq!(&rotated.decrypt(&ct, b"aad").unwrap()[..], b"data");
        let only_new = KeyRing::parse(&format!("k2:{k2}")).unwrap();
        assert!(only_new.decrypt(&ct, b"aad").is_err());
    }

    #[test]
    fn keyring_rejects_bad_keys() {
        assert!(KeyRing::parse("").is_err());
        assert!(KeyRing::parse("k1:c2hvcnQ=").is_err());
        assert!(KeyRing::parse("bad id:AAAA").is_err());
        let k = b64url_encode(&[1u8; 32]);
        assert!(KeyRing::parse(&format!("a:{k},a:{k}")).is_err());
    }

    #[test]
    fn constant_time() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
