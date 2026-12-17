//! Error type for `wallet-core`.
//!
//! Every error string is a fixed, non-sensitive description. Input values, PINs,
//! seeds, KEKs and raw JSON parser messages are never interpolated into errors.

use thiserror::Error;

/// Crate result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by the wallet cryptographic core.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// Argon2id parameters are outside the accepted safety bounds.
    #[error("invalid Argon2id parameters")]
    InvalidArgon2Params,
    /// Argon2id derivation failed inside the primitive.
    #[error("Argon2id derivation failed")]
    Argon2DerivationFailed,
    /// HKDF expand failed.
    #[error("HKDF expand failed")]
    HkdfExpandFailed,
    /// Salt length is outside the accepted bounds.
    #[error("invalid salt length")]
    InvalidSaltLength,
    /// Factor combination does not match the selected mode.
    #[error("invalid factor for mode")]
    InvalidFactor,
    /// Mode string is not supported.
    #[error("unsupported mode")]
    UnsupportedMode,
    /// HKDF info string is not supported.
    #[error("unsupported HKDF info")]
    UnsupportedHkdfInfo,
    /// HKDF info does not match the envelope mode.
    #[error("mode and HKDF info do not match")]
    ModeInfoMismatch,
    /// AEAD algorithm is not supported.
    #[error("unsupported AEAD algorithm")]
    UnsupportedAlgorithm,
    /// Key length is invalid.
    #[error("invalid key length")]
    InvalidKeyLength,
    /// Nonce length is invalid for the selected AEAD algorithm.
    #[error("invalid nonce length")]
    InvalidNonceLength,
    /// Authentication tag length is invalid.
    #[error("invalid tag length")]
    InvalidTagLength,
    /// AEAD encryption failed.
    #[error("AEAD encryption failed")]
    AeadEncryptionFailed,
    /// AEAD authentication failed.
    #[error("AEAD authentication failed")]
    AeadAuthenticationFailed,
    /// Operating-system randomness failed.
    #[error("randomness generation failed")]
    RandomnessFailed,
    /// Envelope version is not supported.
    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(u64),
    /// Wallet id is not 32 lowercase hexadecimal characters.
    #[error("invalid wallet id")]
    InvalidWalletId,
    /// Envelope field failed validation. The payload is a static field path.
    #[error("invalid envelope field: {0}")]
    InvalidEnvelopeField(&'static str),
    /// Envelope JSON is malformed, has unknown fields, or wrong types.
    #[error("invalid envelope JSON")]
    InvalidEnvelopeJson,
    /// Envelope JSON exceeds the configured size limit.
    #[error("envelope JSON exceeds size limit")]
    EnvelopeTooLarge,
    /// Envelope JSON serialization failed.
    #[error("envelope JSON encoding failed")]
    EnvelopeJsonEncodeFailed,
    /// A base64 field is malformed or empty. The payload is a static field path.
    #[error("invalid base64 field: {0}")]
    InvalidBase64(&'static str),
    /// Envelope metadata is invalid.
    #[error("invalid envelope metadata")]
    InvalidMetadata,
    /// Seed payload failed validation. The payload is a static reason.
    #[error("invalid seed payload: {0}")]
    InvalidSeedPayload(&'static str),
    /// Payment PIN is shorter than the minimum length.
    #[error("PIN is shorter than the minimum length")]
    PinTooShort,
    /// Filesystem operation for envelope JSON failed.
    #[error("envelope file I/O failed")]
    Io,
    /// CBOR encoding of the AAD failed.
    #[error("AAD CBOR encoding failed")]
    CborEncodeFailed,
}
