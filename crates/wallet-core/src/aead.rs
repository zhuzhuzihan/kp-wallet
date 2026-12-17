//! Authenticated encryption for envelope payloads.
//!
//! Supported algorithms:
//! - AES-256-GCM: 32-byte key, 12-byte nonce, 16-byte tag;
//! - XChaCha20-Poly1305: 32-byte key, 24-byte nonce, 16-byte tag.
//!
//! Both bind the caller-supplied AAD. Decryption fails closed on any authentication
//! error; there is no fallback algorithm or ciphertext retry.

use std::fmt;
use std::str::FromStr;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// AEAD key length in bytes for both algorithms.
pub const AEAD_KEY_LEN: usize = 32;
/// Authentication tag length in bytes for both algorithms.
pub const AEAD_TAG_LEN: usize = 16;
/// AES-256-GCM nonce length in bytes.
pub const AES256GCM_NONCE_LEN: usize = 12;
/// XChaCha20-Poly1305 nonce length in bytes.
pub const XCHACHA20POLY1305_NONCE_LEN: usize = 24;

/// AEAD algorithm identifier from the envelope schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AeadAlg {
    /// AES-256-GCM with a 12-byte nonce.
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// XChaCha20-Poly1305 with a 24-byte nonce.
    #[serde(rename = "xchacha20poly1305")]
    XChaCha20Poly1305,
}

impl AeadAlg {
    /// All supported algorithms.
    pub const ALL: [Self; 2] = [Self::Aes256Gcm, Self::XChaCha20Poly1305];

    /// Exact JSON / wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::XChaCha20Poly1305 => "xchacha20poly1305",
        }
    }

    /// Parse an algorithm name.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "xchacha20poly1305" => Ok(Self::XChaCha20Poly1305),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }

    /// Required nonce length in bytes.
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes256Gcm => AES256GCM_NONCE_LEN,
            Self::XChaCha20Poly1305 => XCHACHA20POLY1305_NONCE_LEN,
        }
    }

    /// Authentication tag length in bytes.
    pub const fn tag_len(self) -> usize {
        AEAD_TAG_LEN
    }
}

impl fmt::Display for AeadAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AeadAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Ciphertext and detached authentication tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Ciphertext bytes, excluding the tag.
    pub ciphertext: Vec<u8>,
    /// 16-byte authentication tag.
    pub tag: [u8; AEAD_TAG_LEN],
}

impl Sealed {
    /// Ciphertext followed by tag, as expected by combined-format openers.
    pub fn to_combined(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ciphertext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }
}

/// Generate a fresh CSPRNG nonce for `alg` using the OS randomness source.
pub fn generate_nonce(alg: AeadAlg) -> Result<Vec<u8>> {
    let mut nonce = vec![0u8; alg.nonce_len()];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::RandomnessFailed)?;
    Ok(nonce)
}

/// Encrypt with a fresh CSPRNG nonce. Returns `(nonce, sealed)`.
pub fn encrypt(
    alg: AeadAlg,
    key: &[u8; AEAD_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Sealed)> {
    let nonce = generate_nonce(alg)?;
    let sealed = encrypt_with_nonce(alg, key, &nonce, aad, plaintext)?;
    Ok((nonce, sealed))
}

/// Deterministic encryption with an explicit nonce.
///
/// The caller is responsible for never reusing `(key, nonce)`. A nonce of the
/// wrong length is rejected before the cipher is invoked.
pub fn encrypt_with_nonce(
    alg: AeadAlg,
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Sealed> {
    if nonce.len() != alg.nonce_len() {
        return Err(Error::InvalidNonceLength);
    }

    let combined = match alg {
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)?;
            let nonce_ref = AesNonce::from_slice(nonce);
            cipher
                .encrypt(
                    nonce_ref,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadEncryptionFailed)?
        }
        AeadAlg::XChaCha20Poly1305 => {
            let cipher =
                XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)?;
            let nonce_ref = XNonce::from_slice(nonce);
            cipher
                .encrypt(
                    nonce_ref,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadEncryptionFailed)?
        }
    };
    split_combined(combined)
}

fn split_combined(combined: Vec<u8>) -> Result<Sealed> {
    if combined.len() < AEAD_TAG_LEN {
        return Err(Error::AeadEncryptionFailed);
    }
    let split = combined.len() - AEAD_TAG_LEN;
    let mut combined = combined;
    let tag_bytes = combined.split_off(split);
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&tag_bytes);
    Ok(Sealed {
        ciphertext: combined,
        tag,
    })
}

/// Decrypt and authenticate `sealed` with the given algorithm, key, nonce and AAD.
///
/// Any authentication failure returns [`Error::AeadAuthenticationFailed`]; no
/// alternate algorithm is attempted.
pub fn decrypt(
    alg: AeadAlg,
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != alg.nonce_len() {
        return Err(Error::InvalidNonceLength);
    }

    let mut combined = Vec::with_capacity(sealed.ciphertext.len() + AEAD_TAG_LEN);
    combined.extend_from_slice(&sealed.ciphertext);
    combined.extend_from_slice(&sealed.tag);

    let plaintext = match alg {
        AeadAlg::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)?;
            let nonce_ref = AesNonce::from_slice(nonce);
            cipher
                .decrypt(
                    nonce_ref,
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadAuthenticationFailed)?
        }
        AeadAlg::XChaCha20Poly1305 => {
            let cipher =
                XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKeyLength)?;
            let nonce_ref = XNonce::from_slice(nonce);
            cipher
                .decrypt(
                    nonce_ref,
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| Error::AeadAuthenticationFailed)?
        }
    };
    Ok(Zeroizing::new(plaintext))
}

/// Decrypt a combined `ciphertext || tag` buffer.
pub fn decrypt_combined(
    alg: AeadAlg,
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != alg.nonce_len() {
        return Err(Error::InvalidNonceLength);
    }
    if ciphertext_and_tag.len() < AEAD_TAG_LEN {
        return Err(Error::InvalidTagLength);
    }
    let split = ciphertext_and_tag.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ciphertext_and_tag[split..]);
    let sealed = Sealed {
        ciphertext: ciphertext_and_tag[..split].to_vec(),
        tag,
    };
    decrypt(alg, key, nonce, aad, &sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn key_from_hex(value: &str) -> [u8; AEAD_KEY_LEN] {
        let bytes = hex::decode(value).unwrap();
        bytes.try_into().unwrap()
    }

    fn key_zero() -> [u8; AEAD_KEY_LEN] {
        [0u8; AEAD_KEY_LEN]
    }

    #[test]
    fn aes_256_gcm_empty_plaintext_known_vector() {
        let key = key_zero();
        let nonce = [0u8; AES256GCM_NONCE_LEN];
        let sealed = encrypt_with_nonce(AeadAlg::Aes256Gcm, &key, &nonce, &[], &[]).unwrap();
        assert!(sealed.ciphertext.is_empty());
        assert_eq!(hex::encode(sealed.tag), "530f8afbc74536b9a963b4f1c4cb738b");
        let opened = decrypt(AeadAlg::Aes256Gcm, &key, &nonce, &[], &sealed).unwrap();
        assert!(opened.is_empty());
    }

    #[test]
    fn aes_256_gcm_aad_known_vector() {
        let key = key_from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce: Vec<u8> = (0u8..12).collect();
        let aad = b"kp-wallet/aad/v1";
        let plaintext = b"kp-wallet seed payload test";
        let sealed = encrypt_with_nonce(AeadAlg::Aes256Gcm, &key, &nonce, aad, plaintext).unwrap();
        assert_eq!(
            hex::encode(&sealed.ciphertext),
            "2c72fb6ca489ae7ef961e4eed48d581de2afeb5b911f7f085d1491"
        );
        assert_eq!(hex::encode(sealed.tag), "5d8abab2746e6929ea79551b8e0dbbb9");
        let opened = decrypt(AeadAlg::Aes256Gcm, &key, &nonce, aad, &sealed).unwrap();
        assert_eq!(&opened[..], plaintext);
    }

    #[test]
    fn aes_256_gcm_tamper_fails_closed() {
        let key = [0x42u8; AEAD_KEY_LEN];
        let nonce = [0x24u8; AES256GCM_NONCE_LEN];
        let aad = b"aad";
        let plaintext = b"secret payload that must stay private";
        let sealed = encrypt_with_nonce(AeadAlg::Aes256Gcm, &key, &nonce, aad, plaintext).unwrap();

        let mut bad_tag = sealed.clone();
        bad_tag.tag[0] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &key, &nonce, aad, &bad_tag),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_ct = sealed.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &key, &nonce, aad, &bad_ct),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &key, &bad_nonce, aad, &sealed),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_aad = aad.to_vec();
        bad_aad[0] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &key, &nonce, &bad_aad, &sealed),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_key = key;
        bad_key[0] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &bad_key, &nonce, aad, &sealed),
            Err(Error::AeadAuthenticationFailed)
        ));

        let truncated = Sealed {
            ciphertext: sealed.ciphertext[..sealed.ciphertext.len() - 1].to_vec(),
            tag: sealed.tag,
        };
        assert!(matches!(
            decrypt(AeadAlg::Aes256Gcm, &key, &nonce, aad, &truncated),
            Err(Error::AeadAuthenticationFailed)
        ));
    }

    #[test]
    fn xchacha20poly1305_known_vector() {
        let key: [u8; AEAD_KEY_LEN] = (0x80u8..=0x9fu8).collect::<Vec<_>>().try_into().unwrap();
        let nonce: Vec<u8> = (0x40u8..=0x57u8).collect();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e";
        let sealed =
            encrypt_with_nonce(AeadAlg::XChaCha20Poly1305, &key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(hex::encode(&sealed.ciphertext), expected_ct);
        assert_eq!(hex::encode(sealed.tag), "c0875924c1c7987947deafd8780acf49");
        let opened = decrypt(AeadAlg::XChaCha20Poly1305, &key, &nonce, &aad, &sealed).unwrap();
        assert_eq!(&opened[..], &plaintext[..]);
    }

    #[test]
    fn xchacha20poly1305_roundtrip_and_tamper() {
        let key = [0x11u8; AEAD_KEY_LEN];
        let (nonce, sealed) =
            encrypt(AeadAlg::XChaCha20Poly1305, &key, b"aad", b"hello xchacha").unwrap();
        assert_eq!(nonce.len(), XCHACHA20POLY1305_NONCE_LEN);
        let opened = decrypt(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &sealed).unwrap();
        assert_eq!(&opened[..], b"hello xchacha");

        let mut bad_tag = sealed.clone();
        bad_tag.tag[15] ^= 0x80;
        assert!(matches!(
            decrypt(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &bad_tag),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_ct = sealed.clone();
        bad_ct.ciphertext[3] ^= 0x01;
        assert!(matches!(
            decrypt(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &bad_ct),
            Err(Error::AeadAuthenticationFailed)
        ));

        assert!(matches!(
            decrypt(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"bad", &sealed),
            Err(Error::AeadAuthenticationFailed)
        ));

        let mut bad_nonce = nonce.clone();
        bad_nonce[23] ^= 0x01;
        assert!(matches!(
            decrypt(
                AeadAlg::XChaCha20Poly1305,
                &key,
                &bad_nonce,
                b"aad",
                &sealed
            ),
            Err(Error::AeadAuthenticationFailed)
        ));
    }

    #[test]
    fn xchacha20poly1305_combined_decrypt() {
        let key = [0x22u8; AEAD_KEY_LEN];
        let nonce = [0x33u8; XCHACHA20POLY1305_NONCE_LEN];
        let sealed =
            encrypt_with_nonce(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", b"payload")
                .unwrap();
        let combined = sealed.to_combined();
        let opened =
            decrypt_combined(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &combined).unwrap();
        assert_eq!(&opened[..], b"payload");

        let mut tampered = combined;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            decrypt_combined(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &tampered),
            Err(Error::AeadAuthenticationFailed)
        ));
        assert!(matches!(
            decrypt_combined(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"aad", &[0u8; 15]),
            Err(Error::InvalidTagLength)
        ));
    }

    #[test]
    fn nonce_lengths_are_enforced() {
        let key = key_zero();
        for bad_len in [0usize, 11, 13, 24] {
            let nonce = vec![0u8; bad_len];
            assert!(matches!(
                encrypt_with_nonce(AeadAlg::Aes256Gcm, &key, &nonce, b"", b"x"),
                Err(Error::InvalidNonceLength)
            ));
        }
        for bad_len in [0usize, 12, 23, 25] {
            let nonce = vec![0u8; bad_len];
            assert!(matches!(
                encrypt_with_nonce(AeadAlg::XChaCha20Poly1305, &key, &nonce, b"", b"x"),
                Err(Error::InvalidNonceLength)
            ));
        }
    }

    #[test]
    fn random_nonces_are_unique_and_correct_length() {
        for alg in AeadAlg::ALL {
            let mut seen = HashSet::new();
            for _ in 0..128 {
                let nonce = generate_nonce(alg).unwrap();
                assert_eq!(nonce.len(), alg.nonce_len());
                assert!(seen.insert(nonce), "nonce collision");
            }
        }

        let key = [0x55u8; AEAD_KEY_LEN];
        let (nonce_a, sealed_a) =
            encrypt(AeadAlg::Aes256Gcm, &key, b"aad", b"same plaintext").unwrap();
        let (nonce_b, sealed_b) =
            encrypt(AeadAlg::Aes256Gcm, &key, b"aad", b"same plaintext").unwrap();
        assert_ne!(nonce_a, nonce_b);
        assert_ne!(sealed_a.ciphertext, sealed_b.ciphertext);
    }

    #[test]
    fn algorithm_parse_and_lengths() {
        assert_eq!(AeadAlg::parse("aes-256-gcm"), Ok(AeadAlg::Aes256Gcm));
        assert_eq!(
            AeadAlg::parse("xchacha20poly1305"),
            Ok(AeadAlg::XChaCha20Poly1305)
        );
        assert_eq!(
            AeadAlg::parse("chacha20poly1305"),
            Err(Error::UnsupportedAlgorithm)
        );
        assert_eq!(AeadAlg::Aes256Gcm.nonce_len(), 12);
        assert_eq!(AeadAlg::Aes256Gcm.tag_len(), 16);
        assert_eq!(AeadAlg::XChaCha20Poly1305.nonce_len(), 24);
        assert_eq!(AeadAlg::XChaCha20Poly1305.tag_len(), 16);
        assert_eq!(AeadAlg::Aes256Gcm.to_string(), "aes-256-gcm");
        assert_eq!(AeadAlg::XChaCha20Poly1305.to_string(), "xchacha20poly1305");
    }
}
