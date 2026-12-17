//! Ethereum transaction signing and signer recovery.
//!
//! Supports EIP-155 legacy transactions and EIP-1559 (type-2) transactions:
//! canonical RLP encoding, Keccak-256 signing digests, deterministic RFC-6979
//! secp256k1 signatures normalized to low-S, and public-key recovery.
//!
//! `SignedTransaction::hash` is the transaction hash (Keccak-256 of the raw
//! signed bytes, including the EIP-2718 type byte for typed transactions).
//! `recover_signer` expects the *signing digest* that was signed, not the
//! transaction hash.

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

use crate::address::address_from_uncompressed;
use crate::rlp::{encode_bytes, encode_list, encode_uint_u128, encode_uint_u256, encode_uint_u64};
use crate::ChainError;

/// EIP-155 legacy transaction payload.
///
/// `chain_id` must be non-zero; EIP-155 replay protection is always applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTransaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
}

/// One entry of an EIP-1559 access list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessListItem {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

/// EIP-1559 (type-2) dynamic-fee transaction payload.
///
/// `chain_id` must be non-zero and `max_fee_per_gas` must be at least
/// `max_priority_fee_per_gas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip1559Transaction {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub data: Vec<u8>,
    pub access_list: Vec<AccessListItem>,
}

/// Signed transaction bytes plus the recovered-signature components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransaction {
    /// Raw transaction bytes ready for broadcast (RLP for legacy, `0x02 || rlp`
    /// for EIP-1559).
    pub raw: Vec<u8>,
    /// Transaction hash: Keccak-256 of `raw`.
    pub hash: [u8; 32],
    /// Signature recovery parity (0 or 1) for the low-S signature.
    pub y_parity: u8,
    /// Signature `r`, 32 bytes big-endian.
    pub r: [u8; 32],
    /// Signature `s`, 32 bytes big-endian, low-S normalized.
    pub s: [u8; 32],
}

/// Keccak-256 (Ethereum hash function, not SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn encode_to(to: &Option<[u8; 20]>) -> Vec<u8> {
    match to {
        Some(address) => encode_bytes(address),
        None => encode_bytes(&[]),
    }
}

fn validate_legacy(tx: &LegacyTransaction) -> Result<(), ChainError> {
    if tx.chain_id == 0 {
        return Err(ChainError::InvalidTransaction);
    }
    // v = 2 * chain_id + 35 + y_parity must fit in u64.
    if tx
        .chain_id
        .checked_mul(2)
        .and_then(|base| base.checked_add(36))
        .is_none()
    {
        return Err(ChainError::InvalidTransaction);
    }
    Ok(())
}

fn validate_eip1559(tx: &Eip1559Transaction) -> Result<(), ChainError> {
    if tx.chain_id == 0 {
        return Err(ChainError::InvalidTransaction);
    }
    if tx.max_fee_per_gas < tx.max_priority_fee_per_gas {
        return Err(ChainError::InvalidTransaction);
    }
    Ok(())
}

/// Keccak-256 of the EIP-155 unsigned RLP payload
/// `[nonce, gas_price, gas_limit, to, value, data, chain_id, 0, 0]`.
pub fn legacy_signing_hash(tx: &LegacyTransaction) -> Result<[u8; 32], ChainError> {
    validate_legacy(tx)?;
    let payload = encode_list(&[
        encode_uint_u64(tx.nonce),
        encode_uint_u128(tx.gas_price),
        encode_uint_u64(tx.gas_limit),
        encode_to(&tx.to),
        encode_uint_u128(tx.value),
        encode_bytes(&tx.data),
        encode_uint_u64(tx.chain_id),
        encode_uint_u64(0),
        encode_uint_u64(0),
    ]);
    Ok(keccak256(&payload))
}

fn encode_access_list(access_list: &[AccessListItem]) -> Vec<u8> {
    let mut encoded_items = Vec::with_capacity(access_list.len());
    for item in access_list {
        let encoded_keys: Vec<Vec<u8>> = item
            .storage_keys
            .iter()
            .map(|key| encode_bytes(key))
            .collect();
        encoded_items.push(encode_list(&[
            encode_bytes(&item.address),
            encode_list(&encoded_keys),
        ]));
    }
    encode_list(&encoded_items)
}

fn encode_eip1559_base_fields(tx: &Eip1559Transaction) -> Vec<Vec<u8>> {
    vec![
        encode_uint_u64(tx.chain_id),
        encode_uint_u64(tx.nonce),
        encode_uint_u128(tx.max_priority_fee_per_gas),
        encode_uint_u128(tx.max_fee_per_gas),
        encode_uint_u64(tx.gas_limit),
        encode_to(&tx.to),
        encode_uint_u128(tx.value),
        encode_bytes(&tx.data),
        encode_access_list(&tx.access_list),
    ]
}

/// Keccak-256 of `0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
/// max_fee_per_gas, gas_limit, to, value, data, access_list])`.
pub fn eip1559_signing_hash(tx: &Eip1559Transaction) -> Result<[u8; 32], ChainError> {
    validate_eip1559(tx)?;
    let unsigned_payload = encode_list(&encode_eip1559_base_fields(tx));
    let mut preimage = Vec::with_capacity(1 + unsigned_payload.len());
    preimage.push(0x02);
    preimage.extend_from_slice(&unsigned_payload);
    Ok(keccak256(&preimage))
}

/// Sign a 32-byte digest with deterministic RFC-6979 ECDSA and normalize low-S.
///
/// If `s` is normalized from the upper half of the curve order to the lower
/// half (`s' = n - s`), the recovery parity is flipped to keep the recovered
/// public key identical.
fn sign_digest(
    digest: &[u8; 32],
    secret_key: &[u8; 32],
) -> Result<(u8, [u8; 32], [u8; 32]), ChainError> {
    let signing_key = SigningKey::from_slice(secret_key).map_err(|_| ChainError::SigningFailed)?;
    // k256 configures NORMALIZE_S = true, so the returned signature is
    // already low-S normalized and the recovery id parity has been adjusted
    // consistently by the signing implementation.
    let (signature, recovery_id) = signing_key.sign_prehash_recoverable(digest);
    let recid = recovery_id.to_byte();
    // Ethereum can only carry the y-parity bit; an x-reduced R (recid bit 1)
    // has no representation in v / y_parity.
    if recid > 1 {
        return Err(ChainError::SigningFailed);
    }

    let (r_bytes, s_bytes) = signature.split_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&r_bytes);
    s.copy_from_slice(&s_bytes);
    Ok((recid, r, s))
}

/// Sign an EIP-155 legacy transaction.
///
/// Produces `raw = rlp([nonce, gas_price, gas_limit, to, value, data, v, r, s])`
/// with `v = 2 * chain_id + 35 + y_parity`.
pub fn sign_legacy(
    tx: &LegacyTransaction,
    secret_key: &[u8; 32],
) -> Result<SignedTransaction, ChainError> {
    let digest = legacy_signing_hash(tx)?;
    let (y_parity, r, s) = sign_digest(&digest, secret_key)?;

    let v = tx
        .chain_id
        .checked_mul(2)
        .and_then(|base| base.checked_add(35))
        .and_then(|base| base.checked_add(y_parity as u64))
        .ok_or(ChainError::InvalidTransaction)?;

    let raw = encode_list(&[
        encode_uint_u64(tx.nonce),
        encode_uint_u128(tx.gas_price),
        encode_uint_u64(tx.gas_limit),
        encode_to(&tx.to),
        encode_uint_u128(tx.value),
        encode_bytes(&tx.data),
        encode_uint_u64(v),
        encode_uint_u256(&r),
        encode_uint_u256(&s),
    ]);
    let hash = keccak256(&raw);
    Ok(SignedTransaction {
        raw,
        hash,
        y_parity,
        r,
        s,
    })
}

/// Sign an EIP-1559 (type-2) transaction.
///
/// Produces `raw = 0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
/// max_fee_per_gas, gas_limit, to, value, data, access_list, y_parity, r, s])`.
pub fn sign_eip1559(
    tx: &Eip1559Transaction,
    secret_key: &[u8; 32],
) -> Result<SignedTransaction, ChainError> {
    let digest = eip1559_signing_hash(tx)?;
    let (y_parity, r, s) = sign_digest(&digest, secret_key)?;

    let mut fields = encode_eip1559_base_fields(tx);
    fields.push(encode_uint_u64(y_parity as u64));
    fields.push(encode_uint_u256(&r));
    fields.push(encode_uint_u256(&s));
    let signed_payload = encode_list(&fields);

    let mut raw = Vec::with_capacity(1 + signed_payload.len());
    raw.push(0x02);
    raw.extend_from_slice(&signed_payload);
    let hash = keccak256(&raw);
    Ok(SignedTransaction {
        raw,
        hash,
        y_parity,
        r,
        s,
    })
}

/// Recover the 20-byte Ethereum address that signed `hash`.
///
/// `hash` is the 32-byte signing digest (e.g. [`legacy_signing_hash`] or
/// [`eip1559_signing_hash`]), not the transaction hash. Rejects `y_parity > 1`,
/// zero `r` or `s`, out-of-range scalars, and high-S signatures.
pub fn recover_signer(
    hash: &[u8; 32],
    y_parity: u8,
    r: &[u8; 32],
    s: &[u8; 32],
) -> Result<[u8; 20], ChainError> {
    if y_parity > 1 {
        return Err(ChainError::RecoveryFailed);
    }
    if r.iter().all(|&byte| byte == 0) || s.iter().all(|&byte| byte == 0) {
        return Err(ChainError::RecoveryFailed);
    }

    let mut signature_bytes = [0u8; 64];
    signature_bytes[..32].copy_from_slice(r);
    signature_bytes[32..].copy_from_slice(s);
    let signature =
        Signature::from_slice(&signature_bytes).map_err(|_| ChainError::RecoveryFailed)?;

    // s in the upper half of the curve order is malleable and rejected.
    if signature.normalize_s() != signature {
        return Err(ChainError::RecoveryFailed);
    }

    let recovery_id = RecoveryId::from_byte(y_parity).ok_or(ChainError::RecoveryFailed)?;
    let verifying_key =
        VerifyingKey::recover_from_prehash(hash.as_slice(), &signature, recovery_id)
            .map_err(|_| ChainError::RecoveryFailed)?;
    let uncompressed = verifying_key.to_sec1_point(false);
    address_from_uncompressed(uncompressed.as_bytes()).map_err(|_| ChainError::RecoveryFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::SigningKey;

    fn decode_hex<const N: usize>(value: &str) -> [u8; N] {
        let bytes = hex::decode(value).expect("valid hex");
        assert_eq!(bytes.len(), N);
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    fn secret_key() -> [u8; 32] {
        decode_hex::<32>("4646464646464646464646464646464646464646464646464646464646464646")
    }

    fn expected_address(key: &[u8; 32]) -> [u8; 20] {
        let signing_key = SigningKey::from_slice(key).unwrap();
        let uncompressed = signing_key.verifying_key().to_sec1_point(false);
        address_from_uncompressed(uncompressed.as_bytes()).unwrap()
    }

    #[test]
    fn eip155_official_vector() {
        let key = secret_key();
        let tx = LegacyTransaction {
            chain_id: 1,
            nonce: 9,
            gas_price: 20_000_000_000,
            gas_limit: 21000,
            to: Some([0x35u8; 20]),
            value: 1_000_000_000_000_000_000,
            data: Vec::new(),
        };

        // EIP-155 example signing hash.
        let digest = legacy_signing_hash(&tx).unwrap();
        assert_eq!(
            hex::encode(digest),
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        );

        let signed = sign_legacy(&tx, &key).unwrap();

        // EIP-155 official signed transaction.
        assert_eq!(
            hex::encode(&signed.raw),
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(
            hex::encode(signed.r),
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276"
        );
        assert_eq!(
            hex::encode(signed.s),
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        );
        assert_eq!(signed.y_parity, 0);
        // v = 2*1 + 35 + 0 = 37 = 0x25 is encoded in the raw bytes after 0x80.
        assert!(signed.raw.windows(2).any(|w| w == [0x80, 0x25]));

        // Transaction hash is Keccak-256 of the raw signed bytes.
        assert_eq!(signed.hash, keccak256(&signed.raw));
        // Transaction hash = keccak256(signed raw); signing hash is printed above.
        assert_eq!(
            hex::encode(signed.hash),
            "33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788"
        );

        // Recovery over the signing digest returns the signer's address.
        let recovered = recover_signer(&digest, signed.y_parity, &signed.r, &signed.s).unwrap();
        assert_eq!(recovered, expected_address(&key));
        assert_eq!(
            crate::address::to_eip55_checksum(&recovered),
            "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
        );

        // Deterministic: signing twice yields identical bytes.
        let signed_again = sign_legacy(&tx, &key).unwrap();
        assert_eq!(signed, signed_again);
    }

    #[test]
    fn eip1559_access_list_encoding() {
        let item = AccessListItem {
            address: [0x11u8; 20],
            storage_keys: vec![[0xAAu8; 32]],
        };
        let encoded = encode_access_list(&[item]);
        let expected = format!("f838f794{}e1a0{}", "11".repeat(20), "aa".repeat(32));
        assert_eq!(hex::encode(&encoded), expected);
    }

    #[test]
    fn eip1559_sign_and_recover() {
        let key = secret_key();
        let tx = Eip1559Transaction {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21000,
            to: Some([0x35u8; 20]),
            value: 1_000_000_000_000_000_000,
            data: vec![0xde, 0xad, 0xbe, 0xef],
            access_list: vec![
                AccessListItem {
                    address: [0x11u8; 20],
                    storage_keys: vec![[0xAAu8; 32], [0xBBu8; 32]],
                },
                AccessListItem {
                    address: [0x22u8; 20],
                    storage_keys: Vec::new(),
                },
            ],
        };

        let digest = eip1559_signing_hash(&tx).unwrap();
        let signed = sign_eip1559(&tx, &key).unwrap();

        // Fixed deterministic vector for this transaction and key.
        assert_eq!(
            hex::encode(digest),
            "cdce5587bef81d5182b5169292a90a70816ab19a42f5f50cdf8fa8ea6823284b"
        );
        assert_eq!(
            hex::encode(&signed.raw),
            "02f8ea0180843b9aca008506fc23ac00825208943535353535353535353535353535353535353535880de0b6b3a764000084deadbeeff872f859941111111111111111111111111111111111111111f842a0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbd6942222222222222222222222222222222222222222c001a0e617969dbd2681ea98f87a6e2c4384534b9ee6c94d8f6523730823bdc0355359a0194ead6a4f763ea649c8415b7e756c6bd87ffa61f26720c802d54531fea23fe8"
        );
        assert_eq!(
            hex::encode(signed.hash),
            "e0b1d710c43a5e209724cc6bae2e674e6799b4ad63751ecc4786fc4c47bf15cd"
        );
        assert_eq!(
            hex::encode(signed.r),
            "e617969dbd2681ea98f87a6e2c4384534b9ee6c94d8f6523730823bdc0355359"
        );
        assert_eq!(
            hex::encode(signed.s),
            "194ead6a4f763ea649c8415b7e756c6bd87ffa61f26720c802d54531fea23fe8"
        );
        assert_eq!(signed.y_parity, 1);

        assert_eq!(signed.raw[0], 0x02);
        assert_eq!(signed.hash, keccak256(&signed.raw));
        assert!(signed.y_parity <= 1);
        assert!(signed.r.iter().any(|&b| b != 0));
        assert!(signed.s.iter().any(|&b| b != 0));

        // Signature must be low-S.
        let signature_bytes = {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&signed.r);
            buf[32..].copy_from_slice(&signed.s);
            buf
        };
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        assert_eq!(signature.normalize_s(), signature);

        let recovered = recover_signer(&digest, signed.y_parity, &signed.r, &signed.s).unwrap();
        assert_eq!(recovered, expected_address(&key));

        // Deterministic.
        let signed_again = sign_eip1559(&tx, &key).unwrap();
        assert_eq!(signed, signed_again);

        // The access list is part of the signed payload: changing it changes
        // both the signing digest and the recovered transaction hash.
        let mut tx_changed = tx.clone();
        tx_changed.access_list[0].storage_keys.pop();
        assert_ne!(eip1559_signing_hash(&tx_changed).unwrap(), digest);

        // A different chain id changes the signing digest.
        let mut tx_chain = tx.clone();
        tx_chain.chain_id = 5;
        assert_ne!(eip1559_signing_hash(&tx_chain).unwrap(), digest);
    }

    #[test]
    fn eip1559_contract_creation_empty_access_list() {
        let key = secret_key();
        let tx = Eip1559Transaction {
            chain_id: 137,
            nonce: 7,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0,
            gas_limit: 100_000,
            to: None,
            value: 0,
            data: vec![0x60, 0x00, 0x60, 0x00],
            access_list: Vec::new(),
        };
        let digest = eip1559_signing_hash(&tx).unwrap();
        let signed = sign_eip1559(&tx, &key).unwrap();
        assert_eq!(signed.raw[0], 0x02);
        let recovered = recover_signer(&digest, signed.y_parity, &signed.r, &signed.s).unwrap();
        assert_eq!(recovered, expected_address(&key));
    }

    #[test]
    fn legacy_contract_creation_roundtrip() {
        let key = secret_key();
        let tx = LegacyTransaction {
            chain_id: 5,
            nonce: 0,
            gas_price: 1,
            gas_limit: 53_000,
            to: None,
            value: 0,
            data: vec![0x60, 0x00],
        };
        let digest = legacy_signing_hash(&tx).unwrap();
        let signed = sign_legacy(&tx, &key).unwrap();
        assert_eq!(signed.hash, keccak256(&signed.raw));
        let recovered = recover_signer(&digest, signed.y_parity, &signed.r, &signed.s).unwrap();
        assert_eq!(recovered, expected_address(&key));
    }

    #[test]
    fn recover_signer_rejects_high_s_and_malformed_inputs() {
        use k256::elliptic_curve::PrimeField;
        use k256::Scalar;

        let key = secret_key();
        let tx = LegacyTransaction {
            chain_id: 1,
            nonce: 9,
            gas_price: 20_000_000_000,
            gas_limit: 21000,
            to: Some([0x35u8; 20]),
            value: 1_000_000_000_000_000_000,
            data: Vec::new(),
        };
        let digest = legacy_signing_hash(&tx).unwrap();
        let signed = sign_legacy(&tx, &key).unwrap();

        // Construct s' = n - s (high-S) from the valid low-S signature.
        let s_scalar = Option::<Scalar>::from(Scalar::from_repr(signed.s.into())).unwrap();
        let high_s_scalar = -s_scalar;
        let high_s_repr = high_s_scalar.to_repr();
        let mut high_s = [0u8; 32];
        high_s.copy_from_slice(&high_s_repr);
        assert_ne!(high_s, signed.s);
        assert_eq!(
            recover_signer(&digest, signed.y_parity, &signed.r, &high_s),
            Err(ChainError::RecoveryFailed)
        );
        // Flipping parity does not make a high-S signature acceptable.
        assert_eq!(
            recover_signer(&digest, signed.y_parity ^ 1, &signed.r, &high_s),
            Err(ChainError::RecoveryFailed)
        );

        // Zero r or s.
        assert_eq!(
            recover_signer(&digest, signed.y_parity, &[0u8; 32], &signed.s),
            Err(ChainError::RecoveryFailed)
        );
        assert_eq!(
            recover_signer(&digest, signed.y_parity, &signed.r, &[0u8; 32]),
            Err(ChainError::RecoveryFailed)
        );

        // Invalid recovery parity.
        assert_eq!(
            recover_signer(&digest, 2, &signed.r, &signed.s),
            Err(ChainError::RecoveryFailed)
        );
        assert_eq!(
            recover_signer(&digest, 0xff, &signed.r, &signed.s),
            Err(ChainError::RecoveryFailed)
        );

        // r/s >= curve order is out of range.
        let mut r_out_of_range = [0xffu8; 32];
        r_out_of_range[0] = 0xff;
        assert_eq!(
            recover_signer(&digest, signed.y_parity, &r_out_of_range, &signed.s),
            Err(ChainError::RecoveryFailed)
        );

        // The right signature over the wrong digest recovers a different key.
        let mut wrong_digest = digest;
        wrong_digest[0] ^= 0x01;
        let recovered = recover_signer(&wrong_digest, signed.y_parity, &signed.r, &signed.s);
        match recovered {
            Ok(address) => assert_ne!(address, expected_address(&key)),
            Err(ChainError::RecoveryFailed) => {}
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn invalid_transactions_and_keys_rejected() {
        let key = secret_key();

        // Legacy chain id 0.
        let legacy_zero_chain = LegacyTransaction {
            chain_id: 0,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21000,
            to: None,
            value: 0,
            data: Vec::new(),
        };
        assert_eq!(
            legacy_signing_hash(&legacy_zero_chain),
            Err(ChainError::InvalidTransaction)
        );
        assert_eq!(
            sign_legacy(&legacy_zero_chain, &key),
            Err(ChainError::InvalidTransaction)
        );

        // Legacy v overflow: 2 * chain_id + 35 must fit in u64.
        let legacy_overflow = LegacyTransaction {
            chain_id: u64::MAX,
            ..legacy_zero_chain.clone()
        };
        assert_eq!(
            sign_legacy(&legacy_overflow, &key),
            Err(ChainError::InvalidTransaction)
        );
        let legacy_edge = LegacyTransaction {
            chain_id: (u64::MAX - 36) / 2 + 1,
            ..legacy_zero_chain.clone()
        };
        assert_eq!(
            legacy_signing_hash(&legacy_edge),
            Err(ChainError::InvalidTransaction)
        );

        let valid_eip1559 = Eip1559Transaction {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 21000,
            to: None,
            value: 0,
            data: Vec::new(),
            access_list: Vec::new(),
        };

        // EIP-1559 chain id 0.
        let mut tx = valid_eip1559.clone();
        tx.chain_id = 0;
        assert_eq!(
            eip1559_signing_hash(&tx),
            Err(ChainError::InvalidTransaction)
        );
        assert_eq!(sign_eip1559(&tx, &key), Err(ChainError::InvalidTransaction));

        // EIP-1559 max_priority_fee_per_gas > max_fee_per_gas.
        let mut tx = valid_eip1559.clone();
        tx.max_priority_fee_per_gas = 3;
        assert_eq!(
            eip1559_signing_hash(&tx),
            Err(ChainError::InvalidTransaction)
        );
        assert_eq!(sign_eip1559(&tx, &key), Err(ChainError::InvalidTransaction));

        // max_fee == max_priority is allowed.
        let mut tx = valid_eip1559.clone();
        tx.max_priority_fee_per_gas = 2;
        tx.max_fee_per_gas = 2;
        assert!(sign_eip1559(&tx, &key).is_ok());

        // Zero and out-of-range secret keys fail signing.
        let zero_key = [0u8; 32];
        assert_eq!(
            sign_eip1559(&valid_eip1559, &zero_key),
            Err(ChainError::SigningFailed)
        );
        let overflow_key = [0xffu8; 32];
        assert_eq!(
            sign_legacy(&legacy_zero_chain, &overflow_key),
            Err(ChainError::InvalidTransaction)
        );
        let valid_legacy = LegacyTransaction {
            chain_id: 1,
            ..legacy_zero_chain
        };
        assert_eq!(
            sign_legacy(&valid_legacy, &overflow_key),
            Err(ChainError::SigningFailed)
        );
    }
}
