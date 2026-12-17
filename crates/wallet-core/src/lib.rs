//! KP Wallet cryptographic core.
//!
//! This crate implements the seed envelope primitives shared by the signer:
//!
//! - [`kdf`]: Argon2id payment-PIN stretching and HKDF-SHA256 KEK derivation;
//! - [`aead`]: AES-256-GCM and XChaCha20-Poly1305 with AAD;
//! - [`envelope`]: strict envelope v1 JSON model, deterministic-CBOR AAD, seal/open;
//! - [`seed`]: the binary [`SeedPayload`] codec.
//!
//! Secret buffers use `zeroize` wrappers; error strings never contain caller input.

#![forbid(unsafe_code)]

pub mod aead;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod seed;

pub use aead::{AeadAlg, Sealed};
pub use envelope::{
    AeadBlock, Argon2idKdf, Envelope, Factors, HkdfKdf, KdfConfig, Meta, SecurityLevel, TeeFactor,
    YubikeyFactor, YubikeyMethod, YubikeySlot, YubikeyTransport, ENVELOPE_VERSION,
    MAX_ENVELOPE_JSON_BYTES,
};
pub use error::{Error, Result};
pub use kdf::{
    Argon2Params, HkdfInfo, Kek, Mode, ARGON2_DEFAULT_M_KIB, ARGON2_DEFAULT_P, ARGON2_DEFAULT_T,
    ARGON2_OUTPUT_LEN,
};
pub use seed::SeedPayload;
