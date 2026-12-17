//! Binary encoding of the plaintext protected by the seed envelope.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! [version:u8 = 1]
//! [seed_len:u16][seed:seed_len]
//! [passphrase_flag:u8 = 0|1]
//! [passphrase_len:u16][passphrase:passphrase_len]
//! ```
//!
//! Bounds: `16 <= seed_len <= 64`, `passphrase_len <= 64`, and the flag must be
//! consistent with the length (flag 0 iff no passphrase, flag 1 iff length in 1..=64).
//! Trailing bytes and unknown versions are rejected.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

/// Current seed payload version.
pub const SEED_PAYLOAD_VERSION: u8 = 1;
/// Minimum seed length in bytes.
pub const MIN_SEED_LEN: usize = 16;
/// Maximum seed length in bytes.
pub const MAX_SEED_LEN: usize = 64;
/// Maximum BIP39 passphrase length in bytes.
pub const MAX_PASSPHRASE_LEN: usize = 64;
/// Minimum encoded payload size in bytes (minimum seed, no passphrase).
pub const MIN_ENCODED_LEN: usize = 1 + 2 + MIN_SEED_LEN + 1 + 2;
/// Maximum encoded payload size in bytes.
pub const MAX_ENCODED_LEN: usize = 1 + 2 + MAX_SEED_LEN + 1 + 2 + MAX_PASSPHRASE_LEN;

/// Decrypted seed material and optional BIP39 passphrase.
///
/// The fields are private so every instance satisfies the codec invariants. The
/// value zeroizes both buffers on drop and its `Debug` implementation emits only
/// lengths.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SeedPayload {
    seed: Vec<u8>,
    passphrase: Option<Vec<u8>>,
}

impl SeedPayload {
    /// Construct a payload after validating bounds.
    ///
    /// `Some(&[])` is normalized to no passphrase so the encoded flag stays
    /// canonical.
    pub fn new(seed: &[u8], passphrase: Option<&[u8]>) -> Result<Self> {
        if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed.len()) {
            return Err(Error::InvalidSeedPayload("seed length out of bounds"));
        }
        let passphrase = match passphrase {
            Some([]) => None,
            Some(value) => {
                if value.len() > MAX_PASSPHRASE_LEN {
                    return Err(Error::InvalidSeedPayload("passphrase length out of bounds"));
                }
                Some(value.to_vec())
            }
            None => None,
        };
        Ok(Self {
            seed: seed.to_vec(),
            passphrase,
        })
    }

    /// Seed bytes.
    pub fn seed(&self) -> &[u8] {
        &self.seed
    }

    /// Optional BIP39 passphrase bytes.
    pub fn passphrase(&self) -> Option<&[u8]> {
        self.passphrase.as_deref()
    }

    /// Whether a non-empty passphrase is present.
    pub fn has_passphrase(&self) -> bool {
        self.passphrase.is_some()
    }

    /// Encode to the canonical binary layout.
    ///
    /// Cannot fail because the fields are private and validated on construction
    /// or decoding; lengths always fit in `u16`.
    pub fn encode(&self) -> Vec<u8> {
        let passphrase = self.passphrase.as_deref();
        let passphrase_len = passphrase.map_or(0, <[u8]>::len);
        let mut out = Vec::with_capacity(1 + 2 + self.seed.len() + 1 + 2 + passphrase_len);
        out.push(SEED_PAYLOAD_VERSION);
        out.extend_from_slice(&(self.seed.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.seed);
        match passphrase {
            Some(value) => {
                out.push(1);
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u16.to_be_bytes());
            }
        }
        out
    }

    /// Encode into a buffer that zeroizes on drop.
    pub fn encode_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.encode())
    }

    /// Decode and strictly validate the canonical binary layout.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if !(MIN_ENCODED_LEN..=MAX_ENCODED_LEN).contains(&bytes.len()) {
            return Err(Error::InvalidSeedPayload("encoded length out of bounds"));
        }
        if bytes[0] != SEED_PAYLOAD_VERSION {
            return Err(Error::InvalidSeedPayload("unsupported version"));
        }

        let seed_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        if !(MIN_SEED_LEN..=MAX_SEED_LEN).contains(&seed_len) {
            return Err(Error::InvalidSeedPayload("seed length out of bounds"));
        }

        let seed_start = 3;
        let flag_pos = seed_start + seed_len;
        if bytes.len() < flag_pos + 3 {
            return Err(Error::InvalidSeedPayload("truncated payload"));
        }

        let flag = bytes[flag_pos];
        if flag > 1 {
            return Err(Error::InvalidSeedPayload("invalid passphrase flag"));
        }
        let pass_len_pos = flag_pos + 1;
        let pass_len = usize::from(u16::from_be_bytes([
            bytes[pass_len_pos],
            bytes[pass_len_pos + 1],
        ]));
        if pass_len > MAX_PASSPHRASE_LEN {
            return Err(Error::InvalidSeedPayload("passphrase length out of bounds"));
        }
        match flag {
            0 if pass_len != 0 => {
                return Err(Error::InvalidSeedPayload("passphrase flag/length mismatch"));
            }
            1 if pass_len == 0 => {
                return Err(Error::InvalidSeedPayload("passphrase flag/length mismatch"));
            }
            _ => {}
        }

        let pass_start = pass_len_pos + 2;
        let expected_len = pass_start
            .checked_add(pass_len)
            .ok_or(Error::InvalidSeedPayload("encoded length overflow"))?;
        if expected_len != bytes.len() {
            return Err(Error::InvalidSeedPayload(
                "length mismatch or trailing bytes",
            ));
        }

        let seed = bytes[seed_start..flag_pos].to_vec();
        let passphrase = if flag == 1 {
            Some(bytes[pass_start..expected_len].to_vec())
        } else {
            None
        };
        Ok(Self { seed, passphrase })
    }
}

impl fmt::Debug for SeedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedPayload")
            .field("seed_len", &self.seed.len())
            .field("passphrase_len", &self.passphrase.as_ref().map(Vec::len))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed16() -> Vec<u8> {
        (0u8..16).collect()
    }

    #[test]
    fn seed_payload_roundtrip_without_passphrase() {
        let seed = seed16();
        let payload = SeedPayload::new(&seed, None).unwrap();
        let encoded = payload.encode();
        assert_eq!(encoded.len(), 3 + 16 + 3);
        assert_eq!(&encoded[..3], &[1, 0, 16]);
        assert_eq!(&encoded[3..19], seed.as_slice());
        assert_eq!(&encoded[19..], &[0, 0, 0]);

        let decoded = SeedPayload::decode(&encoded).unwrap();
        assert_eq!(decoded.seed(), seed.as_slice());
        assert_eq!(decoded.passphrase(), None);
        assert!(!decoded.has_passphrase());
        assert_eq!(decoded.encode(), encoded);
    }

    #[test]
    fn seed_payload_roundtrip_with_passphrase_and_exact_layout() {
        let seed = seed16();
        let payload = SeedPayload::new(&seed, Some(b"pw")).unwrap();
        let encoded = payload.encode();
        let mut expected = vec![1u8, 0, 16];
        expected.extend_from_slice(&seed);
        expected.extend_from_slice(&[1, 0, 2, b'p', b'w']);
        assert_eq!(encoded, expected);

        let decoded = SeedPayload::decode(&encoded).unwrap();
        assert_eq!(decoded.seed(), seed.as_slice());
        assert_eq!(decoded.passphrase(), Some(&b"pw"[..]));
        assert!(decoded.has_passphrase());
    }

    #[test]
    fn seed_payload_accepts_maximum_bounds() {
        let seed = vec![0xa5u8; MAX_SEED_LEN];
        let passphrase = vec![0x5au8; MAX_PASSPHRASE_LEN];
        let payload = SeedPayload::new(&seed, Some(&passphrase)).unwrap();
        let encoded = payload.encode();
        assert_eq!(encoded.len(), MAX_ENCODED_LEN);
        assert_eq!(encoded[1..3], (MAX_SEED_LEN as u16).to_be_bytes());
        let decoded = SeedPayload::decode(&encoded).unwrap();
        assert_eq!(decoded.seed(), seed.as_slice());
        assert_eq!(decoded.passphrase(), Some(passphrase.as_slice()));
    }

    #[test]
    fn seed_payload_normalizes_empty_passphrase() {
        let payload = SeedPayload::new(&seed16(), Some(&[])).unwrap();
        assert!(!payload.has_passphrase());
        assert_eq!(payload.encode()[19..], [0, 0, 0]);
    }

    #[test]
    fn seed_payload_rejects_constructor_bounds() {
        assert!(matches!(
            SeedPayload::new(&[0u8; 15], None),
            Err(Error::InvalidSeedPayload(_))
        ));
        assert!(matches!(
            SeedPayload::new(&[0u8; 65], None),
            Err(Error::InvalidSeedPayload(_))
        ));
        let seed = seed16();
        let long = vec![0u8; 65];
        assert!(matches!(
            SeedPayload::new(&seed, Some(&long)),
            Err(Error::InvalidSeedPayload(_))
        ));
    }

    fn valid_minimal() -> Vec<u8> {
        let mut encoded = vec![1u8, 0, 16];
        encoded.extend_from_slice(&seed16());
        encoded.extend_from_slice(&[0, 0, 0]);
        encoded
    }

    #[test]
    fn seed_payload_rejects_version_and_length_bounds() {
        let mut bad_version = valid_minimal();
        bad_version[0] = 2;
        assert!(matches!(
            SeedPayload::decode(&bad_version),
            Err(Error::InvalidSeedPayload(_))
        ));

        // seed_len = 15
        let mut short_seed = vec![1u8, 0, 15];
        short_seed.extend_from_slice(&[0u8; 15]);
        short_seed.extend_from_slice(&[0, 0, 0]);
        assert!(matches!(
            SeedPayload::decode(&short_seed),
            Err(Error::InvalidSeedPayload(_))
        ));

        // seed_len = 65
        let mut long_seed = vec![1u8, 0, 65];
        long_seed.extend_from_slice(&[0u8; 65]);
        long_seed.extend_from_slice(&[0, 0, 0]);
        assert!(matches!(
            SeedPayload::decode(&long_seed),
            Err(Error::InvalidSeedPayload(_))
        ));

        // passphrase_len = 65
        let mut long_pass = vec![1u8, 0, 16];
        long_pass.extend_from_slice(&seed16());
        long_pass.extend_from_slice(&[1, 0, 65]);
        long_pass.extend_from_slice(&[0u8; 65]);
        assert!(matches!(
            SeedPayload::decode(&long_pass),
            Err(Error::InvalidSeedPayload(_))
        ));
    }

    #[test]
    fn seed_payload_rejects_flag_inconsistency_and_trailing_bytes() {
        // flag 2
        let mut bad_flag = valid_minimal();
        bad_flag[19] = 2;
        assert!(matches!(
            SeedPayload::decode(&bad_flag),
            Err(Error::InvalidSeedPayload(_))
        ));

        // flag 0 with nonzero passphrase length (and one extra byte)
        let mut flag0_nonzero = valid_minimal();
        flag0_nonzero[20..22].copy_from_slice(&1u16.to_be_bytes());
        flag0_nonzero.push(b'x');
        assert!(matches!(
            SeedPayload::decode(&flag0_nonzero),
            Err(Error::InvalidSeedPayload(_))
        ));

        // flag 1 with zero passphrase length
        let mut flag1_zero = valid_minimal();
        flag1_zero[19] = 1;
        assert!(matches!(
            SeedPayload::decode(&flag1_zero),
            Err(Error::InvalidSeedPayload(_))
        ));

        // trailing byte
        let mut trailing = valid_minimal();
        trailing.push(0);
        assert!(matches!(
            SeedPayload::decode(&trailing),
            Err(Error::InvalidSeedPayload(_))
        ));

        // truncated
        let mut truncated = valid_minimal();
        truncated.pop();
        assert!(matches!(
            SeedPayload::decode(&truncated),
            Err(Error::InvalidSeedPayload(_))
        ));

        // passphrase length larger than remaining bytes
        let mut short_pass = valid_minimal();
        short_pass[19] = 1;
        short_pass[20..22].copy_from_slice(&4u16.to_be_bytes());
        short_pass.extend_from_slice(b"ab");
        assert!(matches!(
            SeedPayload::decode(&short_pass),
            Err(Error::InvalidSeedPayload(_))
        ));
    }

    #[test]
    fn seed_payload_debug_redacts_secrets() {
        let mut seed = vec![0u8; 16];
        for (i, byte) in seed.iter_mut().enumerate() {
            *byte = 0xd0u8.wrapping_add(i as u8);
        }
        let payload = SeedPayload::new(&seed, Some(b"hunter2")).unwrap();
        let rendered = format!("{payload:?}");
        assert!(rendered.contains("seed_len: 16"));
        assert!(rendered.contains("passphrase_len: Some(7)"));
        assert!(!rendered.contains("hunter2"));
        assert!(!rendered.contains("d0"));
        assert!(!rendered.contains("208"));
    }
}
