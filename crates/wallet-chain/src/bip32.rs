//! BIP32 hierarchical deterministic key derivation over secp256k1.

use std::fmt;

use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, Scalar, SecretKey};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::address::{address_from_compressed, to_eip55_checksum};
use crate::ChainError;

type HmacSha512 = Hmac<Sha512>;

/// BIP32 extended private key: secret scalar, chain code, and depth.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedPrivateKey {
    secret: [u8; 32],
    chain_code: [u8; 32],
    depth: u8,
}

impl fmt::Debug for ExtendedPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedPrivateKey")
            .field("depth", &self.depth)
            .field("secret", &"[REDACTED]")
            .field("chain_code", &"[REDACTED]")
            .finish()
    }
}

/// Account derived on the EVM path `m/44'/60'/0'/0/{index}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedAccount {
    pub index: u32,
    pub path: String,
    pub address: [u8; 20],
    pub address_eip55: String,
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&tag);
    out
}

fn ser32(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Scalar, ChainError> {
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(bytes);
    Option::<Scalar>::from(Scalar::from_repr(repr)).ok_or(ChainError::InvalidChildKey)
}

/// Child key from `parse256(IL)` and the parent secret:
/// `child = (IL + parent) mod n`, rejecting `IL >= n` and `child == 0`.
fn combine_child(parent_secret: &[u8; 32], il: &[u8; 32]) -> Result<[u8; 32], ChainError> {
    let il_scalar = scalar_from_bytes(il)?;
    let parent_scalar = scalar_from_bytes(parent_secret)?;
    let child_scalar = il_scalar + parent_scalar;
    let child_bytes = child_scalar.to_bytes();
    let mut child = [0u8; 32];
    child.copy_from_slice(&child_bytes);
    if child.iter().all(|&b| b == 0) {
        return Err(ChainError::InvalidChildKey);
    }
    // Re-check canonical non-zero scalar.
    SecretKey::from_slice(&child).map_err(|_| ChainError::InvalidChildKey)?;
    Ok(child)
}

impl ExtendedPrivateKey {
    /// Derive a root (depth 0) extended private key from a BIP32 seed.
    ///
    /// Seed length must be 16..=64 bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self, ChainError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(ChainError::InvalidSeed);
        }
        let i = hmac_sha512(b"Bitcoin seed", seed);
        let mut il = Zeroizing::new([0u8; 32]);
        il.copy_from_slice(&i[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        // Master secret: IL must be a valid non-zero scalar below n.
        SecretKey::from_slice(&il[..]).map_err(|_| ChainError::InvalidSeed)?;
        Ok(Self {
            secret: *il,
            chain_code,
            depth: 0,
        })
    }

    /// Derive a child key at `index` (0..2^31) either hardened or normal.
    pub fn derive_child(&self, index: u32, hardened: bool) -> Result<Self, ChainError> {
        if index >= 0x8000_0000 {
            return Err(ChainError::InvalidChildKey);
        }
        if self.depth == u8::MAX {
            return Err(ChainError::InvalidChildKey);
        }
        let mut data = Zeroizing::new(Vec::with_capacity(37));
        if hardened {
            data.push(0x00);
            data.extend_from_slice(&self.secret);
            data.extend_from_slice(&ser32(index | 0x8000_0000));
        } else {
            let compressed = self.public_key_compressed();
            data.extend_from_slice(&compressed);
            data.extend_from_slice(&ser32(index));
        }
        let i = hmac_sha512(&self.chain_code, &data);
        let mut il = Zeroizing::new([0u8; 32]);
        il.copy_from_slice(&i[..32]);
        let mut child_chain_code = [0u8; 32];
        child_chain_code.copy_from_slice(&i[32..]);
        let child_secret = combine_child(&self.secret, &il)?;
        Ok(Self {
            secret: child_secret,
            chain_code: child_chain_code,
            depth: self.depth + 1,
        })
    }

    /// Derive along an absolute BIP32 path such as `m/44'/60'/0'/0/0`.
    ///
    /// Strict grammar: `m`, or `m/` followed by one or more segments of
    /// decimal digits (no leading zeros except `0`) with an optional `'`
    /// hardened marker. Segments must be `< 2^31`.
    pub fn derive_path(&self, path: &str) -> Result<Self, ChainError> {
        if path == "m" {
            return Ok(self.clone());
        }
        let rest = path.strip_prefix("m/").ok_or(ChainError::InvalidPath)?;
        if rest.is_empty() {
            return Err(ChainError::InvalidPath);
        }
        let mut key = self.clone();
        for segment in rest.split('/') {
            if segment.is_empty() {
                return Err(ChainError::InvalidPath);
            }
            let (digits, hardened) = match segment.strip_suffix('\'') {
                Some(d) => (d, true),
                None => (segment, false),
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ChainError::InvalidPath);
            }
            if digits.len() > 1 && digits.starts_with('0') {
                return Err(ChainError::InvalidPath);
            }
            let index: u64 = digits.parse().map_err(|_| ChainError::InvalidPath)?;
            if index >= 0x8000_0000 {
                return Err(ChainError::InvalidPath);
            }
            key = key.derive_child(index as u32, hardened)?;
        }
        Ok(key)
    }

    /// Raw 32-byte private scalar.
    pub fn secret_key(&self) -> &[u8; 32] {
        &self.secret
    }

    /// 32-byte chain code.
    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// Derivation depth (root = 0).
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Compressed SEC1 public key (33 bytes).
    pub fn public_key_compressed(&self) -> [u8; 33] {
        let secret = SecretKey::from_slice(&self.secret).expect("stored secret is validated");
        let point = secret.public_key().to_sec1_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// 20-byte EVM address derived from the compressed public key.
    pub fn address(&self) -> [u8; 20] {
        address_from_compressed(&self.public_key_compressed())
            .expect("derived public key is a valid secp256k1 point")
    }
}

/// Derive the EVM account at `m/44'/60'/0'/0/{index}` from a BIP32 seed.
pub fn derive_eth_account(seed: &[u8], index: u32) -> Result<DerivedAccount, ChainError> {
    if index >= 0x8000_0000 {
        return Err(ChainError::InvalidChildKey);
    }
    let root = ExtendedPrivateKey::from_seed(seed)?;
    let key = root
        .derive_child(44, true)?
        .derive_child(60, true)?
        .derive_child(0, true)?
        .derive_child(0, false)?
        .derive_child(index, false)?;
    let address = key.address();
    let address_eip55 = to_eip55_checksum(&address);
    Ok(DerivedAccount {
        index,
        path: format!("m/44'/60'/0'/0/{index}"),
        address,
        address_eip55,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn seed_length_bounds() {
        assert_eq!(
            ExtendedPrivateKey::from_seed(&[0u8; 15]).unwrap_err(),
            ChainError::InvalidSeed
        );
        assert_eq!(
            ExtendedPrivateKey::from_seed(&[0u8; 65]).unwrap_err(),
            ChainError::InvalidSeed
        );
        assert!(ExtendedPrivateKey::from_seed(&[0u8; 16]).is_ok());
        assert!(ExtendedPrivateKey::from_seed(&[0u8; 64]).is_ok());
    }

    #[test]
    fn bip32_test_vector_1_master_and_m0h() {
        let seed = decode_hex("000102030405060708090a0b0c0d0e0f");
        let master = ExtendedPrivateKey::from_seed(&seed).unwrap();
        assert_eq!(master.depth(), 0);
        assert_eq!(
            hex::encode(master.secret_key()),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
        assert_eq!(
            hex::encode(master.chain_code()),
            "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508"
        );
        assert_eq!(
            hex::encode(master.public_key_compressed()),
            "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
        );

        let child = master.derive_child(0, true).unwrap();
        assert_eq!(child.depth(), 1);
        let expected_pk = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea";
        let expected_cc = "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141";
        assert_eq!(hex::encode(child.secret_key()), expected_pk);
        assert_eq!(hex::encode(child.chain_code()), expected_cc);

        let via_path = master.derive_path("m/0'").unwrap();
        assert_eq!(hex::encode(via_path.secret_key()), expected_pk);
        assert_eq!(hex::encode(via_path.chain_code()), expected_cc);

        // BIP32 vector 1: m/0'/1
        let m0h1 = child.derive_child(1, false).unwrap();
        assert_eq!(
            hex::encode(m0h1.secret_key()),
            "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"
        );
        assert_eq!(
            hex::encode(m0h1.chain_code()),
            "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19"
        );
    }

    #[test]
    fn hardhat_mnemonic_address_vector() {
        let phrase = "test test test test test test test test test test test junk";
        // Hardhat's default mnemonic is a valid 12-word BIP39 phrase.
        let seed = crate::mnemonic::mnemonic_to_seed_for_vectors(phrase, "").unwrap();
        let account = derive_eth_account(&seed[..], 0).unwrap();
        assert_eq!(account.index, 0);
        assert_eq!(account.path, "m/44'/60'/0'/0/0");
        assert_eq!(
            account.address_eip55,
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
        );
        assert_eq!(
            hex::encode(account.address),
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn derive_path_rejects_malformed_paths() {
        let master = ExtendedPrivateKey::from_seed(&[1u8; 32]).unwrap();
        for bad in [
            "",
            "M/0'",
            "m/",
            "m//0",
            "m/0''",
            "m/0h",
            "m/-1",
            "m/2147483648",
            "m/4294967295",
            "m/0x1",
            "m/a",
            "m/ 0",
            "m/00",
            "m/01",
            "m/0/",
            "/0",
            "44'/60'/0'/0/0",
        ] {
            assert_eq!(
                master.derive_path(bad).unwrap_err(),
                ChainError::InvalidPath,
                "path {bad:?} should be rejected"
            );
        }
        assert_eq!(master.derive_path("m").unwrap().depth(), 0);
        let p = master.derive_path("m/44'/60'/0'/0/0").unwrap();
        assert_eq!(p.depth(), 5);
    }

    #[test]
    fn derive_child_rejects_high_bit_index_and_depth_overflow() {
        let master = ExtendedPrivateKey::from_seed(&[2u8; 32]).unwrap();
        assert_eq!(
            master.derive_child(0x8000_0000, false).unwrap_err(),
            ChainError::InvalidChildKey
        );
        assert_eq!(
            master.derive_child(u32::MAX, true).unwrap_err(),
            ChainError::InvalidChildKey
        );

        let deep = ExtendedPrivateKey {
            secret: master.secret,
            chain_code: master.chain_code,
            depth: u8::MAX,
        };
        assert_eq!(
            deep.derive_child(0, false).unwrap_err(),
            ChainError::InvalidChildKey
        );
    }

    #[test]
    fn combine_child_rejects_il_ge_n_and_zero_child() {
        // secp256k1 order n.
        let order = decode_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        let mut il = [0u8; 32];
        il.copy_from_slice(&order);
        let parent = [0u8; 31]
            .iter()
            .chain([1u8].iter())
            .copied()
            .collect::<Vec<u8>>();
        let mut parent_arr = [0u8; 32];
        parent_arr.copy_from_slice(&parent);

        // IL == n must be rejected before reduction.
        assert_eq!(
            combine_child(&parent_arr, &il).unwrap_err(),
            ChainError::InvalidChildKey
        );

        // IL = n - 1 with parent = 1 gives child = 0 mod n, rejected.
        let mut il_zero_child =
            decode_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        il_zero_child[31] = 0x40; // n - 1
        let mut il_arr = [0u8; 32];
        il_arr.copy_from_slice(&il_zero_child);
        assert_eq!(
            combine_child(&parent_arr, &il_arr).unwrap_err(),
            ChainError::InvalidChildKey
        );

        // IL = 1 with parent = 1 gives child = 2.
        let mut one = [0u8; 32];
        one[31] = 1;
        let child = combine_child(&parent_arr, &one).unwrap();
        assert_eq!(child[31], 2);
    }

    #[test]
    fn derive_eth_account_rejects_hardened_index() {
        assert_eq!(
            derive_eth_account(&[0u8; 32], 0x8000_0000).unwrap_err(),
            ChainError::InvalidChildKey
        );
    }

    #[test]
    fn debug_redacts_secret_and_chain_code() {
        let key = ExtendedPrivateKey::from_seed(&[3u8; 32]).unwrap();
        let secret_hex = hex::encode(key.secret_key());
        let chain_hex = hex::encode(key.chain_code());
        let rendered = format!("{key:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains(&secret_hex));
        assert!(!rendered.contains(&chain_hex));
    }

    #[test]
    fn key_is_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ExtendedPrivateKey>();

        let mut key = ExtendedPrivateKey::from_seed(&[4u8; 32]).unwrap();
        key.zeroize();
        assert_eq!(key.secret_key(), &[0u8; 32]);
        assert_eq!(key.chain_code(), &[0u8; 32]);
    }
}
