//! P-256 identity keys and `sigA` / `sigB` signatures.
//!
//! Signing hash (domain-separated, prehashed):
//! * request: `SHA-256("kp-wallet/request/v1" || deterministic_cbor(request \ sigA))`
//! * response: `SHA-256("kp-wallet/response/v1" || deterministic_cbor(response \ sigB))`
//! * watch-only: the response domain is used (the protocol defines no separate
//!   watch-only domain string): `SHA-256("kp-wallet/response/v1" || deterministic_cbor(descriptor \ sigB))`.
//!
//! The 32-byte digest is passed directly to ECDSA P-256 as the prehash (no
//! second SHA-256). Wire signatures are `p256:<base64url-no-pad>` over 64-byte
//! compact `r || s` with low-S enforced on both encode and verify. Public keys
//! use the same prefix with a compressed SEC1 point (33 bytes); decoding also
//! accepts a 65-byte uncompressed SEC1 point.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{ProtocolError, SignatureError};
use crate::types::{SignRequest, SignResponse, WatchOnlyDescriptor};
use crate::wire;
use crate::{PROTOCOL_VERSION, RESPONSE_DOMAIN};

/// Domain prefix for `sigA` (request signatures).
pub const REQUEST_DOMAIN: &[u8] = b"kp-wallet/request/v1";
/// Domain prefix for `sigB` (response and watch-only signatures).
pub const WATCH_ONLY_DOMAIN: &[u8] = RESPONSE_DOMAIN;
/// Signature and public-key text prefix.
pub const P256_PREFIX: &str = "p256:";
/// Domain prefix for the deterministic seed-to-identity-key helper.
const IDENTITY_KEY_DOMAIN: &[u8] = b"kp-wallet/identity-key/v1";
/// Iterations of the seed-to-key hash (counter is a single byte).
const IDENTITY_KEY_TRIES: u16 = 256;

/// P-256 group order `n` (big-endian).
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `floor(n / 2)`: the highest `s` accepted as low-S.
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

fn is_low_s(raw: &[u8; 64]) -> bool {
    let mut s = [0u8; 32];
    s.copy_from_slice(&raw[32..64]);
    s <= P256_HALF_N
}

fn subtract_be(minuend: &[u8; 32], subtrahend: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = i16::from(minuend[i]) - i16::from(subtrahend[i]) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn normalize_low_s(mut raw: [u8; 64]) -> [u8; 64] {
    if !is_low_s(&raw) {
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw[32..64]);
        let low = subtract_be(&P256_N, &s);
        raw[32..64].copy_from_slice(&low);
    }
    raw
}

fn encode_signature(signature: &Signature) -> String {
    let bytes = signature.to_bytes();
    let mut raw = [0u8; 64];
    raw.copy_from_slice(bytes.as_slice());
    let raw = normalize_low_s(raw);
    format!("{P256_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
}

fn decode_base64url_strict(text: &str) -> Result<Vec<u8>, SignatureError> {
    if text.contains('=') {
        return Err(SignatureError::InvalidBase64);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| SignatureError::InvalidBase64)?;
    if URL_SAFE_NO_PAD.encode(&raw) != text {
        return Err(SignatureError::InvalidBase64);
    }
    Ok(raw)
}

fn decode_signature(text: &str) -> Result<Signature, ProtocolError> {
    let body = text
        .strip_prefix(P256_PREFIX)
        .ok_or(ProtocolError::Signature(SignatureError::WrongPrefix))?;
    let raw = decode_base64url_strict(body).map_err(ProtocolError::Signature)?;
    if raw.len() != 64 {
        return Err(ProtocolError::Signature(SignatureError::WrongLength));
    }
    let mut compact = [0u8; 64];
    compact.copy_from_slice(&raw);
    if !is_low_s(&compact) {
        return Err(ProtocolError::Signature(SignatureError::HighS));
    }
    Signature::from_slice(&compact)
        .map_err(|_| ProtocolError::Signature(SignatureError::InvalidSignature))
}

fn digest_with_domain(domain: &[u8], cbor: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(cbor);
    let output = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&output);
    digest
}

/// Signing digest for `sigA`: SHA-256 of the request domain and the canonical
/// CBOR of the request with `sigA` removed. The current `sigA` value is
/// ignored.
pub fn request_signing_digest(request: &SignRequest) -> Result<[u8; 32], ProtocolError> {
    let cbor = wire::encode_without_field(request, "sigA")?;
    Ok(digest_with_domain(REQUEST_DOMAIN, &cbor))
}

/// Signing digest for `sigB`: SHA-256 of the response domain and the canonical
/// CBOR of the response with `sigB` removed. The current `sigB` value is
/// ignored.
pub fn response_signing_digest(response: &SignResponse) -> Result<[u8; 32], ProtocolError> {
    let cbor = wire::encode_without_field(response, "sigB")?;
    Ok(digest_with_domain(RESPONSE_DOMAIN, &cbor))
}

/// Signing digest for a watch-only descriptor `sigB`. Uses the response domain
/// (see module docs) over the canonical CBOR of the descriptor with `sigB`
/// removed.
pub fn watch_only_signing_digest(
    descriptor: &WatchOnlyDescriptor,
) -> Result<[u8; 32], ProtocolError> {
    let cbor = wire::encode_without_field(descriptor, "sigB")?;
    Ok(digest_with_domain(WATCH_ONLY_DOMAIN, &cbor))
}

/// Build a P-256 signing key from a 32-byte scalar. The scalar must be in
/// `[1, n - 1]`; otherwise `ProtocolError::Crypto` is returned.
pub fn signing_key_from_bytes(bytes: &[u8; 32]) -> Result<SigningKey, ProtocolError> {
    SigningKey::from_slice(bytes).map_err(|_| ProtocolError::Crypto)
}

/// Deterministically derive a P-256 identity signing key from arbitrary seed
/// bytes: `SHA-256("kp-wallet/identity-key/v1" || len_be64(seed) || seed || counter_be16)`
/// for the first counter in `0..256` whose digest is a valid nonzero scalar.
/// This mirrors a device secure-store key for tests and local tooling; the
/// seed itself never leaves the caller.
pub fn signing_key_from_seed(seed: &[u8]) -> Result<SigningKey, ProtocolError> {
    for counter in 0..IDENTITY_KEY_TRIES {
        let mut hasher = Sha256::new();
        hasher.update(IDENTITY_KEY_DOMAIN);
        hasher.update((seed.len() as u64).to_be_bytes());
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let output = hasher.finalize();
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&output);
        let derived = SigningKey::from_slice(&candidate);
        candidate.zeroize();
        if let Ok(key) = derived {
            return Ok(key);
        }
    }
    Err(ProtocolError::Crypto)
}

/// Encode a verifying key as `p256:<base64url-no-pad>` over the 33-byte
/// compressed SEC1 point.
pub fn encode_verifying_key(key: &VerifyingKey) -> String {
    let point = key.to_encoded_point(true);
    format!("{P256_PREFIX}{}", URL_SAFE_NO_PAD.encode(point.as_bytes()))
}

/// Decode a `p256:<base64url-no-pad>` verifying key. Accepts a compressed
/// 33-byte or uncompressed 65-byte SEC1 point; rejects a wrong prefix,
/// non-canonical base64url, or any other length.
pub fn decode_verifying_key(text: &str) -> Result<VerifyingKey, ProtocolError> {
    let body = text
        .strip_prefix(P256_PREFIX)
        .ok_or(ProtocolError::Signature(SignatureError::WrongPrefix))?;
    let raw = decode_base64url_strict(body).map_err(ProtocolError::Signature)?;
    if raw.len() != 33 && raw.len() != 65 {
        return Err(ProtocolError::Signature(SignatureError::WrongLength));
    }
    VerifyingKey::from_sec1_bytes(&raw)
        .map_err(|_| ProtocolError::Signature(SignatureError::InvalidSignature))
}

/// Sign `request` in place with Phone A's identity key, setting `sigA`.
/// Signing is deterministic (RFC 6979 through the p256 signer) and low-S.
pub fn sign_request(request: &mut SignRequest, key: &SigningKey) -> Result<(), ProtocolError> {
    request.sig_a.clear();
    let digest = request_signing_digest(request)?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|_| ProtocolError::Crypto)?;
    request.sig_a = encode_signature(&signature);
    Ok(())
}

/// Verify `request.sigA` against Phone A's paired identity key.
pub fn verify_sig_a(request: &SignRequest, key: &VerifyingKey) -> Result<(), ProtocolError> {
    let signature = decode_signature(&request.sig_a)?;
    let digest = request_signing_digest(request)?;
    key.verify_prehash(&digest, &signature)
        .map_err(|_| ProtocolError::Signature(SignatureError::VerificationFailed))
}

/// Sign `response` in place with Phone B's identity key, setting `sigB`.
pub fn sign_response(response: &mut SignResponse, key: &SigningKey) -> Result<(), ProtocolError> {
    response.sig_b.clear();
    let digest = response_signing_digest(response)?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|_| ProtocolError::Crypto)?;
    response.sig_b = encode_signature(&signature);
    Ok(())
}

/// Verify `response.sigB` against Phone B's paired identity key.
pub fn verify_sig_b(response: &SignResponse, key: &VerifyingKey) -> Result<(), ProtocolError> {
    let signature = decode_signature(&response.sig_b)?;
    let digest = response_signing_digest(response)?;
    key.verify_prehash(&digest, &signature)
        .map_err(|_| ProtocolError::Signature(SignatureError::VerificationFailed))
}

/// Build and sign a `rejected` response carrying `reasonCode` and `reason`.
/// The resulting response passes [`crate::validate::validate_response_shape`].
pub fn build_rejected_response(
    request_id: &str,
    code: crate::error::ReasonCode,
    reason: &str,
    key: &SigningKey,
) -> Result<SignResponse, ProtocolError> {
    let mut response = SignResponse {
        v: PROTOCOL_VERSION,
        request_id: request_id.to_owned(),
        status: crate::types::Status::Rejected,
        result: None,
        reason_code: Some(code),
        reason: Some(reason.to_owned()),
        yubikey_attestation: None,
        sig_b: String::new(),
    };
    sign_response(&mut response, key)?;
    crate::validate::validate_response_shape(&response)?;
    Ok(response)
}

/// Sign a watch-only descriptor in place with Phone B's identity key.
pub fn sign_watch_only(
    descriptor: &mut WatchOnlyDescriptor,
    key: &SigningKey,
) -> Result<(), ProtocolError> {
    descriptor.sig_b.clear();
    let digest = watch_only_signing_digest(descriptor)?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|_| ProtocolError::Crypto)?;
    descriptor.sig_b = encode_signature(&signature);
    Ok(())
}

/// Verify a watch-only descriptor `sigB` against Phone B's paired identity key.
pub fn verify_watch_only(
    descriptor: &WatchOnlyDescriptor,
    key: &VerifyingKey,
) -> Result<(), ProtocolError> {
    let signature = decode_signature(&descriptor.sig_b)?;
    let digest = watch_only_signing_digest(descriptor)?;
    key.verify_prehash(&digest, &signature)
        .map_err(|_| ProtocolError::Signature(SignatureError::VerificationFailed))
}
