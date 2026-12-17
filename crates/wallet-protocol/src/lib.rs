//! KP Wallet protocol v1.
//!
//! Wire objects ([`SignRequest`], [`SignResponse`], [`WatchOnlyDescriptor`])
//! use deterministic CBOR (RFC 8949 core deterministic encoding); their JSON
//! shape matches `signer/docs/protocol/*.schema.json`.
//!
//! Identity signatures are P-256 ECDSA over a domain-separated SHA-256 digest,
//! signed and verified directly as a prehash (no second SHA-256 pass):
//! * `sigA = ECDSA_P256(SHA-256("kp-wallet/request/v1" || CBOR(request \ sigA)))`
//! * `sigB = ECDSA_P256(SHA-256("kp-wallet/response/v1" || CBOR(response \ sigB)))`
//! * watch-only `sigB` uses the response domain over the descriptor without
//!   `sigB` (the protocol defines no separate watch-only domain string)
//!
//! Signatures are `p256:<base64url-no-pad>` over 64-byte compact `r || s` with
//! low-S enforced on both encode and verify. The 17 `reasonCode` values are
//! modelled by [`ReasonCode`].
//!
//! Wire limits: request 64 KiB, response 128 KiB, watch-only 64 KiB. Decoding
//! is strict: canonical CBOR, canonical re-encoding equality, unknown
//! fields/keys rejected, trailing bytes rejected, `v == 1` enforced.
//!
//! Conservative interpretations are documented in [`validate`], [`crypto`],
//! and [`wire`].

#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;

#[cfg(test)]
mod tests;
pub mod types;
pub mod validate;
mod wire;

pub use crypto::{
    build_rejected_response, decode_verifying_key, encode_verifying_key, request_signing_digest,
    response_signing_digest, sign_request, sign_response, sign_watch_only, signing_key_from_bytes,
    signing_key_from_seed, verify_sig_a, verify_sig_b, verify_watch_only,
    watch_only_signing_digest, P256_PREFIX, REQUEST_DOMAIN, WATCH_ONLY_DOMAIN,
};
pub use error::{ProtocolError, ReasonCode, SignatureError};
pub use p256::ecdsa::{SigningKey, VerifyingKey};
pub use types::{
    Account, DecodedTxSummary, JsonObject, Kind, MessageFormat, ResultPayload, SignRequest,
    SignResponse, Source, SourceType, Status, TxValue, TypedData, ViewerSummary,
    WatchOnlyDescriptor, YubikeyAttestation,
};
pub use validate::{
    check_account_binding, check_chain, check_expiry, check_lifetime_shape, check_viewer_summary,
    is_derivation_path, is_hex_address, is_lower_hex_32, parse_address, validate_basic,
    validate_payload_and_source, validate_request, validate_response_for_request,
    validate_response_shape, validate_structure, validate_structure_with_max_validity,
    validate_watch_only_shape, ReplayCache, ValidationParams, DEFAULT_CLOCK_SKEW_SECS,
    DEFAULT_MAX_VALIDITY_SECS, MAX_REQUEST_ID_LEN, MIN_REQUEST_ID_LEN,
    REPLAY_RETENTION_MARGIN_SECS,
};

/// Protocol version (`v` field) for all v1 wire objects.
pub const PROTOCOL_VERSION: u64 = 1;
/// Maximum encoded request size (64 KiB).
pub const MAX_REQUEST_CBOR: usize = 64 * 1024;
/// Maximum encoded response size (128 KiB).
pub const MAX_RESPONSE_CBOR: usize = 128 * 1024;
/// Maximum encoded watch-only descriptor size (64 KiB).
pub const MAX_WATCH_ONLY_CBOR: usize = 64 * 1024;
/// `sigB` domain separation prefix.
pub const RESPONSE_DOMAIN: &[u8] = b"kp-wallet/response/v1";
