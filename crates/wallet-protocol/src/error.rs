//! Error types for the KP Wallet protocol crate.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Low-level error from the protocol wire, JSON conversion, or P-256 layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Deterministic CBOR encode/decode failure.
    Cbor(String),
    /// JSON conversion or `serde` (unknown field, bad enum, wrong type) failure.
    Json(String),
    /// Wire object exceeded its configured byte limit.
    TooLarge { max: usize, actual: usize },
    /// Input bytes were structurally valid but not the canonical re-encoding.
    NonCanonical(String),
    /// Semantic validation failure of a wire body (missing field, bad version, ...).
    Invalid(String),
    /// Signature text or signature verification failure.
    Signature(SignatureError),
    /// Key generation, signing, or other cryptographic operation failure.
    Crypto,
}

/// Specific reason a signature string or signature check was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// Signature did not start with the exact `p256:` prefix.
    WrongPrefix,
    /// Base64url body was not canonical no-padding base64url.
    InvalidBase64,
    /// Decoded signature was not exactly 64 bytes (`r || s`).
    WrongLength,
    /// `s` was greater than `n / 2` (high-S / malleable signature).
    HighS,
    /// Bytes could not be parsed as a compact P-256 ECDSA signature.
    InvalidSignature,
    /// Signature was well-formed but did not verify for the digest and key.
    VerificationFailed,
}

impl ProtocolError {
    /// Conservative mapping of any wire/crypto error to a protocol reason code.
    /// All such failures are reported as `REQUEST_INVALID` when a signer cannot
    /// trust the request (protocol.md §6: unverifiable identity is dropped; a
    /// signed rejection uses the request's own parsing failure code instead).
    pub fn as_reason_code(&self) -> ReasonCode {
        ReasonCode::RequestInvalid
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Cbor(message) => write!(f, "cbor codec error: {message}"),
            ProtocolError::Json(message) => write!(f, "protocol json error: {message}"),
            ProtocolError::TooLarge { max, actual } => {
                write!(f, "wire object {actual} bytes exceeds limit {max}")
            }
            ProtocolError::NonCanonical(message) => {
                write!(f, "non-canonical wire encoding: {message}")
            }
            ProtocolError::Invalid(message) => write!(f, "invalid protocol object: {message}"),
            ProtocolError::Signature(error) => write!(f, "invalid signature: {error}"),
            ProtocolError::Crypto => write!(f, "signature operation failed"),
        }
    }
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            SignatureError::WrongPrefix => "missing p256: prefix",
            SignatureError::InvalidBase64 => "non-canonical base64url signature body",
            SignatureError::WrongLength => "signature is not 64 bytes",
            SignatureError::HighS => "high-S signature rejected",
            SignatureError::InvalidSignature => "malformed compact ECDSA signature",
            SignatureError::VerificationFailed => "ECDSA verification failed",
        };
        f.write_str(text)
    }
}

impl std::error::Error for ProtocolError {}

impl From<wallet_cbor::Error> for ProtocolError {
    fn from(error: wallet_cbor::Error) -> Self {
        ProtocolError::Cbor(error.to_string())
    }
}

/// All 17 `reasonCode` values defined by `signer/docs/protocol.md` §5.3 and the
/// `sign-response` schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    UserRejected,
    RequestExpired,
    RequestReplay,
    RequestInvalid,
    UnsupportedChain,
    UnsupportedTxType,
    UnsupportedMethod,
    WalletUnknown,
    AccountMismatch,
    SummaryMismatch,
    PayloadInvalid,
    AuthFailed,
    HardwareUnavailable,
    AeadFailed,
    BlindSignDisabled,
    PolicyRejected,
    InternalError,
}

impl ReasonCode {
    /// Every reason code in schema order.
    pub const ALL: [ReasonCode; 17] = [
        ReasonCode::UserRejected,
        ReasonCode::RequestExpired,
        ReasonCode::RequestReplay,
        ReasonCode::RequestInvalid,
        ReasonCode::UnsupportedChain,
        ReasonCode::UnsupportedTxType,
        ReasonCode::UnsupportedMethod,
        ReasonCode::WalletUnknown,
        ReasonCode::AccountMismatch,
        ReasonCode::SummaryMismatch,
        ReasonCode::PayloadInvalid,
        ReasonCode::AuthFailed,
        ReasonCode::HardwareUnavailable,
        ReasonCode::AeadFailed,
        ReasonCode::BlindSignDisabled,
        ReasonCode::PolicyRejected,
        ReasonCode::InternalError,
    ];

    /// Canonical wire string (`SCREAMING_SNAKE_CASE`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonCode::UserRejected => "USER_REJECTED",
            ReasonCode::RequestExpired => "REQUEST_EXPIRED",
            ReasonCode::RequestReplay => "REQUEST_REPLAY",
            ReasonCode::RequestInvalid => "REQUEST_INVALID",
            ReasonCode::UnsupportedChain => "UNSUPPORTED_CHAIN",
            ReasonCode::UnsupportedTxType => "UNSUPPORTED_TX_TYPE",
            ReasonCode::UnsupportedMethod => "UNSUPPORTED_METHOD",
            ReasonCode::WalletUnknown => "WALLET_UNKNOWN",
            ReasonCode::AccountMismatch => "ACCOUNT_MISMATCH",
            ReasonCode::SummaryMismatch => "SUMMARY_MISMATCH",
            ReasonCode::PayloadInvalid => "PAYLOAD_INVALID",
            ReasonCode::AuthFailed => "AUTH_FAILED",
            ReasonCode::HardwareUnavailable => "HARDWARE_UNAVAILABLE",
            ReasonCode::AeadFailed => "AEAD_FAILED",
            ReasonCode::BlindSignDisabled => "BLIND_SIGN_DISABLED",
            ReasonCode::PolicyRejected => "POLICY_REJECTED",
            ReasonCode::InternalError => "INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
