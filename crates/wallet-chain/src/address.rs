//! EVM address derivation and EIP-55 checksum handling.

use crate::ChainError;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::PublicKey;
use sha3::{Digest, Keccak256};

/// Compute the Keccak-256 digest of `data`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derive the 20-byte EVM address from an uncompressed SEC1 public key
/// (`0x04 || X || Y`, 65 bytes).
///
/// The address is the last 20 bytes of `keccak256(pubkey[1..])`.
pub fn address_from_uncompressed(pubkey: &[u8]) -> Result<[u8; 20], ChainError> {
    if pubkey.len() != 65 || pubkey[0] != 0x04 {
        return Err(ChainError::InvalidAddress);
    }
    let hash = keccak256(&pubkey[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    Ok(address)
}

/// Derive the 20-byte EVM address from a compressed SEC1 public key (33 bytes).
pub fn address_from_compressed(pubkey: &[u8]) -> Result<[u8; 20], ChainError> {
    if pubkey.len() != 33 || (pubkey[0] != 0x02 && pubkey[0] != 0x03) {
        return Err(ChainError::InvalidAddress);
    }
    let public_key = PublicKey::from_sec1_bytes(pubkey).map_err(|_| ChainError::InvalidAddress)?;
    let point = public_key.to_sec1_point(false);
    address_from_uncompressed(point.as_bytes())
}

/// Encode an address as EIP-55 mixed-case checksum string (`0x...`).
///
/// Hex letters are uppercased when the corresponding nibble of
/// `keccak256(lowercase_hex)` is `>= 8`.
pub fn to_eip55_checksum(address: &[u8; 20]) -> String {
    let lower = hex::encode(address);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if nibble >= 8 && ch.is_ascii_alphabetic() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse an EVM address (`0x` + 40 hex digits).
///
/// All-lowercase and all-uppercase forms are accepted. Mixed-case input must
/// match the EIP-55 checksum exactly.
pub fn parse_address(input: &str) -> Result<[u8; 20], ChainError> {
    let body = input.strip_prefix("0x").ok_or(ChainError::InvalidAddress)?;
    if body.len() != 40 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChainError::InvalidAddress);
    }
    let decoded = hex::decode(body).map_err(|_| ChainError::InvalidAddress)?;
    let mut address = [0u8; 20];
    address.copy_from_slice(&decoded);

    let has_lower = body.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = body.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        let expected = to_eip55_checksum(&address);
        if input != expected {
            return Err(ChainError::InvalidAddress);
        }
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EIP55_EXAMPLES: [&str; 4] = [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ];

    #[test]
    fn keccak256_empty_vector() {
        let digest = keccak256(b"");
        assert_eq!(
            hex::encode(digest),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn address_from_private_key_one_public_key() {
        // secp256k1 generator point (private key = 1).
        let uncompressed = hex::decode(
            "0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798\
             483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8",
        )
        .unwrap();
        let compressed =
            hex::decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
                .unwrap();

        let from_uncompressed = address_from_uncompressed(&uncompressed).unwrap();
        let from_compressed = address_from_compressed(&compressed).unwrap();
        assert_eq!(from_uncompressed, from_compressed);
        assert_eq!(
            to_eip55_checksum(&from_uncompressed),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
    }

    #[test]
    fn address_from_uncompressed_rejects_bad_shape() {
        assert_eq!(
            address_from_uncompressed(&[0u8; 64]),
            Err(ChainError::InvalidAddress)
        );
        let mut wrong_prefix = [0u8; 65];
        wrong_prefix[0] = 0x02;
        assert_eq!(
            address_from_uncompressed(&wrong_prefix),
            Err(ChainError::InvalidAddress)
        );
        let mut right = [0u8; 65];
        right[0] = 0x04;
        right[64] = 1;
        assert!(address_from_uncompressed(&right).is_ok());
    }

    #[test]
    fn address_from_compressed_rejects_invalid_point() {
        let mut x_ge_p = [0xffu8; 33];
        x_ge_p[0] = 0x02;
        assert_eq!(
            address_from_compressed(&x_ge_p),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(
            address_from_compressed(&[0x04; 33]),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(
            address_from_compressed(&[0x02; 32]),
            Err(ChainError::InvalidAddress)
        );
    }

    #[test]
    fn eip55_official_examples() {
        for example in EIP55_EXAMPLES {
            let bytes = parse_address(&example.to_ascii_lowercase()).unwrap();
            assert_eq!(to_eip55_checksum(&bytes), example);
            assert_eq!(parse_address(example).unwrap(), bytes);
            assert_eq!(
                parse_address(&example.to_ascii_uppercase().replacen("0X", "0x", 1)).unwrap(),
                bytes
            );
            assert_eq!(parse_address(&example.to_ascii_lowercase()).unwrap(), bytes);
        }
    }

    #[test]
    fn parse_address_rejects_bad_checksum_and_shapes() {
        // Mixed case with one flipped letter must fail checksum.
        let bad = "0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assert_eq!(parse_address(bad), Err(ChainError::InvalidAddress));

        assert_eq!(
            parse_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed0"),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(
            parse_address("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(
            parse_address("0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(
            parse_address("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaeg"),
            Err(ChainError::InvalidAddress)
        );
        assert_eq!(parse_address(""), Err(ChainError::InvalidAddress));
    }

    #[test]
    fn all_lower_and_all_upper_accepted() {
        let lower = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed";
        let upper = "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED";
        let expected = parse_address(EIP55_EXAMPLES[0]).unwrap();
        assert_eq!(parse_address(lower).unwrap(), expected);
        assert_eq!(parse_address(upper).unwrap(), expected);
    }
}
