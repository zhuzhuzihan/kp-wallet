//! Seed envelope v1: strict JSON model, AAD construction, seal/open API.
//!
//! The JSON shape mirrors `signer/docs/envelope.schema.json` exactly, including
//! `additionalProperties: false` at every object level. Optional fields are
//! omitted when absent; `factors.tee.wrappedKtee` additionally accepts JSON `null`
//! (normalized to absent).
//!
//! AAD is RFC 8949 core deterministic CBOR of:
//!
//! ```text
//! {
//!   v, walletId, mode, kdf, factors, meta,
//!   aead: { alg, nonce }
//! }
//! ```
//!
//! Optional fields are omitted from the CBOR map when absent. `ciphertext` and
//! `tag` are excluded. The nested `aead` map contains only `alg` and `nonce`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use wallet_cbor::Value;
use zeroize::Zeroizing;

use crate::aead::{self, AeadAlg, Sealed, AEAD_TAG_LEN};
use crate::error::{Error, Result};
use crate::kdf::{self, Argon2Params, HkdfInfo, Kek, Mode, SALT_LEN};
use crate::seed::SeedPayload;

/// Current envelope version.
pub const ENVELOPE_VERSION: u64 = 1;
/// Maximum envelope JSON size accepted by load/save helpers (64 KiB).
pub const MAX_ENVELOPE_JSON_BYTES: usize = 64 * 1024;

fn deserialize_optional_strict<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Seed envelope v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Envelope version; must be `1`.
    pub v: u64,
    /// 16-byte random wallet id as 32 lowercase hex characters.
    #[serde(rename = "walletId")]
    pub wallet_id: String,
    /// Unlock mode.
    pub mode: Mode,
    /// Argon2id and HKDF parameters.
    pub kdf: KdfConfig,
    /// Hardware factor metadata.
    pub factors: Factors,
    /// AEAD algorithm, nonce, ciphertext and optional tag.
    pub aead: AeadBlock,
    /// Public wallet metadata.
    pub meta: Meta,
}

/// KDF block of the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfConfig {
    /// Argon2id parameters and PIN salt.
    pub argon2id: Argon2idKdf,
    /// HKDF salt and mode-bound info.
    pub hkdf: HkdfKdf,
}

/// Argon2id parameters stored in the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Argon2idKdf {
    /// Memory cost in KiB.
    pub m: u32,
    /// Time cost.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
    /// Base64 of the 16-byte `salt_pin`.
    pub salt: String,
}

/// HKDF parameters stored in the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HkdfKdf {
    /// Base64 of the 16-byte `salt_kek`.
    pub salt: String,
    /// Mode-bound info string.
    pub info: HkdfInfo,
}

/// Hardware factor metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Factors {
    /// TEE / Secure Enclave factor metadata.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub tee: Option<TeeFactor>,
    /// YubiKey factor metadata.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub yubikey: Option<YubikeyFactor>,
}

/// TEE factor metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeFactor {
    /// Alias of the TEE / Secure Enclave key.
    #[serde(rename = "keyAlias")]
    pub key_alias: String,
    /// Hardware security level.
    #[serde(rename = "securityLevel")]
    pub security_level: SecurityLevel,
    /// Optional wrapped `k_tee`; JSON `null` is normalized to absent.
    #[serde(
        rename = "wrappedKtee",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub wrapped_ktee: Option<String>,
}

/// TEE security level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// Android StrongBox.
    #[serde(rename = "strongbox")]
    StrongBox,
    /// Android TEE.
    #[serde(rename = "tee")]
    Tee,
    /// iOS Secure Enclave.
    #[serde(rename = "secure-enclave")]
    SecureEnclave,
}

impl SecurityLevel {
    /// Exact JSON string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrongBox => "strongbox",
            Self::Tee => "tee",
            Self::SecureEnclave => "secure-enclave",
        }
    }
}

/// YubiKey factor metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YubikeyFactor {
    /// Hardware factor method.
    pub method: YubikeyMethod,
    /// FIDO2 credential id (required for `fido2-hmac-secret`).
    #[serde(
        rename = "credentialId",
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_id: Option<String>,
    /// FIDO2 hmac-secret salt (required for `fido2-hmac-secret`).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub salt: Option<String>,
    /// Transport.
    pub transport: YubikeyTransport,
    /// Must be `true` (touch is always required).
    #[serde(rename = "requiresTouch")]
    pub requires_touch: bool,
    /// PIV slot (required for `piv-rsa2048-oaep`; only `"9d"` is valid).
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub slot: Option<YubikeySlot>,
    /// PIV RSA-OAEP encrypted shard (required for `piv-rsa2048-oaep`).
    #[serde(
        rename = "shardCiphertext",
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub shard_ciphertext: Option<String>,
}

/// YubiKey factor method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum YubikeyMethod {
    /// FIDO2 hmac-secret.
    #[serde(rename = "fido2-hmac-secret")]
    Fido2HmacSecret,
    /// PIV 9D RSA-2048 OAEP.
    #[serde(rename = "piv-rsa2048-oaep")]
    PivRsa2048Oaep,
}

impl YubikeyMethod {
    /// Exact JSON string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fido2HmacSecret => "fido2-hmac-secret",
            Self::PivRsa2048Oaep => "piv-rsa2048-oaep",
        }
    }
}

/// YubiKey transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum YubikeyTransport {
    /// NFC.
    #[serde(rename = "nfc")]
    Nfc,
    /// USB.
    #[serde(rename = "usb")]
    Usb,
}

impl YubikeyTransport {
    /// Exact JSON string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nfc => "nfc",
            Self::Usb => "usb",
        }
    }
}

/// PIV slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum YubikeySlot {
    /// Slot 9D.
    #[serde(rename = "9d")]
    Slot9d,
}

impl YubikeySlot {
    /// Exact JSON string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slot9d => "9d",
        }
    }
}

/// AEAD block of the envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AeadBlock {
    /// AEAD algorithm.
    pub alg: AeadAlg,
    /// Base64 nonce (`12` bytes for AES-256-GCM, `24` bytes for XChaCha20-Poly1305).
    pub nonce: String,
    /// Base64 ciphertext. For the optional tag-less XChaCha form, the trailing
    /// 16 bytes of the decoded value are the tag.
    pub ciphertext: String,
    /// Base64 16-byte tag; mandatory for AES-256-GCM, optional for XChaCha20-Poly1305.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub tag: Option<String>,
}

/// Public wallet metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// Ethereum-style address (`0x` + 40 hex characters).
    pub address: String,
    /// Derivation path (`m/44'/60'/0'/0/0`).
    pub path: String,
    /// Unix timestamp in seconds.
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    /// Optional display label.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_strict",
        skip_serializing_if = "Option::is_none"
    )]
    pub label: Option<String>,
}

impl KdfConfig {
    /// Build a KDF block from raw salts and Argon2id parameters.
    ///
    /// Both salts must be exactly 16 bytes. The HKDF info is fixed by `mode`.
    pub fn new(mode: Mode, params: Argon2Params, salt_pin: &[u8], salt_kek: &[u8]) -> Result<Self> {
        params.validate()?;
        if salt_pin.len() != SALT_LEN || salt_kek.len() != SALT_LEN {
            return Err(Error::InvalidSaltLength);
        }
        Ok(Self {
            argon2id: Argon2idKdf {
                m: params.m,
                t: params.t,
                p: params.p,
                salt: STANDARD.encode(salt_pin),
            },
            hkdf: HkdfKdf {
                salt: STANDARD.encode(salt_kek),
                info: mode.hkdf_info(),
            },
        })
    }

    /// Validated Argon2id parameters from the envelope.
    pub fn argon2_params(&self) -> Result<Argon2Params> {
        Argon2Params::new(self.argon2id.m, self.argon2id.t, self.argon2id.p)
    }

    /// Decode the 16-byte `salt_pin`.
    pub fn decode_salt_pin(&self) -> Result<[u8; SALT_LEN]> {
        let bytes = decode_b64("kdf.argon2id.salt", &self.argon2id.salt)?;
        let out: [u8; SALT_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidSaltLength)?;
        Ok(out)
    }

    /// Decode the 16-byte `salt_kek`.
    pub fn decode_salt_kek(&self) -> Result<[u8; SALT_LEN]> {
        let bytes = decode_b64("kdf.hkdf.salt", &self.hkdf.salt)?;
        let out: [u8; SALT_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidSaltLength)?;
        Ok(out)
    }

    fn validate(&self, mode: Mode) -> Result<()> {
        kdf::validate_mode_info(mode, self.hkdf.info)?;
        let _ = self.argon2_params()?;
        let _ = self.decode_salt_pin()?;
        let _ = self.decode_salt_kek()?;
        Ok(())
    }
}

impl Factors {
    fn validate(&self, mode: Mode) -> Result<()> {
        match mode {
            Mode::TeePin => {
                if self.tee.is_none() || self.yubikey.is_some() {
                    return Err(Error::InvalidEnvelopeField("factors"));
                }
            }
            Mode::YubikeyPin => {
                if self.yubikey.is_none() || self.tee.is_some() {
                    return Err(Error::InvalidEnvelopeField("factors"));
                }
            }
            Mode::TeeYubikeyPin => {
                if self.tee.is_none() || self.yubikey.is_none() {
                    return Err(Error::InvalidEnvelopeField("factors"));
                }
            }
        }
        if let Some(tee) = &self.tee {
            tee.validate()?;
        }
        if let Some(yubikey) = &self.yubikey {
            yubikey.validate()?;
        }
        Ok(())
    }
}

impl TeeFactor {
    fn validate(&self) -> Result<()> {
        if self.key_alias.is_empty() {
            return Err(Error::InvalidEnvelopeField("factors.tee.keyAlias"));
        }
        Ok(())
    }
}

impl YubikeyFactor {
    fn validate(&self) -> Result<()> {
        if !self.requires_touch {
            return Err(Error::InvalidEnvelopeField("factors.yubikey.requiresTouch"));
        }
        if let Some(credential_id) = &self.credential_id {
            if credential_id.is_empty() {
                return Err(Error::InvalidEnvelopeField("factors.yubikey.credentialId"));
            }
        }
        if let Some(salt) = &self.salt {
            if salt.is_empty() {
                return Err(Error::InvalidEnvelopeField("factors.yubikey.salt"));
            }
        }
        if let Some(shard) = &self.shard_ciphertext {
            if shard.is_empty() {
                return Err(Error::InvalidEnvelopeField(
                    "factors.yubikey.shardCiphertext",
                ));
            }
        }

        match self.method {
            YubikeyMethod::Fido2HmacSecret => {
                if self.credential_id.is_none() || self.salt.is_none() {
                    return Err(Error::InvalidEnvelopeField(
                        "factors.yubikey.credentialId/salt",
                    ));
                }
            }
            YubikeyMethod::PivRsa2048Oaep => {
                if self.shard_ciphertext.is_none() || self.slot.is_none() {
                    return Err(Error::InvalidEnvelopeField(
                        "factors.yubikey.shardCiphertext/slot",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Meta {
    fn validate(&self) -> Result<()> {
        if !is_valid_address(&self.address) {
            return Err(Error::InvalidMetadata);
        }
        if !is_valid_derivation_path(&self.path) {
            return Err(Error::InvalidMetadata);
        }
        Ok(())
    }
}

fn is_valid_address(address: &str) -> bool {
    let bytes = address.as_bytes();
    bytes.len() == 42 && bytes.starts_with(b"0x") && bytes[2..].iter().all(u8::is_ascii_hexdigit)
}

fn is_valid_derivation_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'm') {
        return false;
    }
    let mut index = 1;
    let mut segments = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'/' {
            return false;
        }
        index += 1;
        let digits_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == digits_start {
            return false;
        }
        if index < bytes.len() && bytes[index] == b'\'' {
            index += 1;
        }
        segments += 1;
    }
    segments > 0
}

/// Validate a wallet id and decode its 16 bytes.
pub fn decode_wallet_id(wallet_id: &str) -> Result<[u8; 16]> {
    if wallet_id.len() != 32
        || !wallet_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::InvalidWalletId);
    }
    let mut out = [0u8; 16];
    hex::decode_to_slice(wallet_id, &mut out).map_err(|_| Error::InvalidWalletId)?;
    Ok(out)
}

fn decode_b64(field: &'static str, value: &str) -> Result<Vec<u8>> {
    if value.is_empty() {
        return Err(Error::InvalidBase64(field));
    }
    STANDARD
        .decode(value)
        .map_err(|_| Error::InvalidBase64(field))
}

fn cbor_map(entries: Vec<(&'static str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (Value::Text(key.to_owned()), value))
            .collect(),
    )
}

impl Envelope {
    /// Construct an unsealed envelope with validated header fields.
    ///
    /// `nonce` and `ciphertext` start empty and are filled by [`Envelope::seal`]
    /// or [`Envelope::seal_with_nonce`].
    pub fn new(
        wallet_id: impl Into<String>,
        mode: Mode,
        kdf: KdfConfig,
        factors: Factors,
        meta: Meta,
        alg: AeadAlg,
    ) -> Result<Self> {
        let envelope = Self {
            v: ENVELOPE_VERSION,
            wallet_id: wallet_id.into(),
            mode,
            kdf,
            factors,
            aead: AeadBlock {
                alg,
                nonce: String::new(),
                ciphertext: String::new(),
                tag: None,
            },
            meta,
        };
        envelope.validate_static()?;
        Ok(envelope)
    }

    fn validate_static(&self) -> Result<()> {
        if self.v != ENVELOPE_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        let _ = decode_wallet_id(&self.wallet_id)?;
        self.kdf.validate(self.mode)?;
        self.factors.validate(self.mode)?;
        self.meta.validate()?;
        Ok(())
    }

    fn validate_header(&self) -> Result<()> {
        self.validate_static()?;
        let nonce = decode_b64("aead.nonce", &self.aead.nonce)?;
        if nonce.len() != self.aead.alg.nonce_len() {
            return Err(Error::InvalidNonceLength);
        }
        Ok(())
    }

    /// Validate the complete envelope before decryption: version, wallet id,
    /// mode/info pairing, KDF bounds and salts, factor requirements, metadata,
    /// nonce length, ciphertext encoding and tag requirements.
    pub fn validate(&self) -> Result<()> {
        self.validate_header()?;
        let ciphertext = decode_b64("aead.ciphertext", &self.aead.ciphertext)?;
        if ciphertext.is_empty() {
            return Err(Error::InvalidEnvelopeField("aead.ciphertext"));
        }
        match &self.aead.tag {
            Some(tag) => {
                let tag_bytes = decode_b64("aead.tag", tag)?;
                if tag_bytes.len() != AEAD_TAG_LEN {
                    return Err(Error::InvalidTagLength);
                }
            }
            None => {
                if self.aead.alg == AeadAlg::Aes256Gcm {
                    return Err(Error::InvalidEnvelopeField("aead.tag"));
                }
                if ciphertext.len() < AEAD_TAG_LEN {
                    return Err(Error::InvalidEnvelopeField("aead.ciphertext"));
                }
            }
        }
        Ok(())
    }

    fn aad_value(&self) -> Value {
        let kdf = cbor_map(vec![
            (
                "argon2id",
                cbor_map(vec![
                    ("m", Value::Unsigned(u64::from(self.kdf.argon2id.m))),
                    ("t", Value::Unsigned(u64::from(self.kdf.argon2id.t))),
                    ("p", Value::Unsigned(u64::from(self.kdf.argon2id.p))),
                    ("salt", Value::Text(self.kdf.argon2id.salt.clone())),
                ]),
            ),
            (
                "hkdf",
                cbor_map(vec![
                    ("salt", Value::Text(self.kdf.hkdf.salt.clone())),
                    ("info", Value::Text(self.kdf.hkdf.info.as_str().to_owned())),
                ]),
            ),
        ]);

        let mut factor_entries: Vec<(&'static str, Value)> = Vec::new();
        if let Some(tee) = &self.factors.tee {
            let mut tee_entries = vec![
                ("keyAlias", Value::Text(tee.key_alias.clone())),
                (
                    "securityLevel",
                    Value::Text(tee.security_level.as_str().to_owned()),
                ),
            ];
            if let Some(wrapped) = &tee.wrapped_ktee {
                tee_entries.push(("wrappedKtee", Value::Text(wrapped.clone())));
            }
            factor_entries.push(("tee", cbor_map(tee_entries)));
        }
        if let Some(yubikey) = &self.factors.yubikey {
            let mut yubikey_entries = vec![
                ("method", Value::Text(yubikey.method.as_str().to_owned())),
                (
                    "transport",
                    Value::Text(yubikey.transport.as_str().to_owned()),
                ),
                ("requiresTouch", Value::Bool(yubikey.requires_touch)),
            ];
            if let Some(credential_id) = &yubikey.credential_id {
                yubikey_entries.push(("credentialId", Value::Text(credential_id.clone())));
            }
            if let Some(salt) = &yubikey.salt {
                yubikey_entries.push(("salt", Value::Text(salt.clone())));
            }
            if let Some(slot) = yubikey.slot {
                yubikey_entries.push(("slot", Value::Text(slot.as_str().to_owned())));
            }
            if let Some(shard) = &yubikey.shard_ciphertext {
                yubikey_entries.push(("shardCiphertext", Value::Text(shard.clone())));
            }
            factor_entries.push(("yubikey", cbor_map(yubikey_entries)));
        }
        let factors = cbor_map(factor_entries);

        let mut meta_entries = vec![
            ("address", Value::Text(self.meta.address.clone())),
            ("path", Value::Text(self.meta.path.clone())),
            ("createdAt", Value::Unsigned(self.meta.created_at)),
        ];
        if let Some(label) = &self.meta.label {
            meta_entries.push(("label", Value::Text(label.clone())));
        }
        let meta = cbor_map(meta_entries);

        let aead = cbor_map(vec![
            ("alg", Value::Text(self.aead.alg.as_str().to_owned())),
            ("nonce", Value::Text(self.aead.nonce.clone())),
        ]);

        cbor_map(vec![
            ("v", Value::Unsigned(self.v)),
            ("walletId", Value::Text(self.wallet_id.clone())),
            ("mode", Value::Text(self.mode.as_str().to_owned())),
            ("kdf", kdf),
            ("factors", factors),
            ("meta", meta),
            ("aead", aead),
        ])
    }

    /// Build the deterministic-CBOR AAD for the current header.
    ///
    /// Validates all header fields first. The result depends on the envelope
    /// header only (`v`, `walletId`, `mode`, `kdf`, `factors`, `meta`, `aead.alg`,
    /// `aead.nonce`), never on `ciphertext` or `tag`.
    pub fn aad(&self) -> Result<Vec<u8>> {
        self.validate_header()?;
        wallet_cbor::encode(&self.aad_value()).map_err(|_| Error::CborEncodeFailed)
    }

    /// Seal arbitrary non-empty plaintext with a fresh CSPRNG nonce.
    pub fn seal(&mut self, kek: &[u8; 32], plaintext: &[u8]) -> Result<()> {
        self.validate_static()?;
        let nonce = aead::generate_nonce(self.aead.alg)?;
        self.seal_with_nonce(kek, &nonce, plaintext)
    }

    /// Seal with an explicit nonce (deterministic tests / vector generation).
    ///
    /// Always writes a detached tag for both algorithms, keeping the JSON form
    /// uniform for external implementations. Empty plaintext is rejected because
    /// the envelope schema requires a non-empty `ciphertext` string.
    pub fn seal_with_nonce(
        &mut self,
        kek: &[u8; 32],
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<()> {
        self.validate_static()?;
        if plaintext.is_empty() {
            return Err(Error::InvalidEnvelopeField("plaintext"));
        }
        if nonce.len() != self.aead.alg.nonce_len() {
            return Err(Error::InvalidNonceLength);
        }

        self.aead.nonce = STANDARD.encode(nonce);
        self.aead.ciphertext.clear();
        self.aead.tag = None;
        let aad = self.aad()?;
        let sealed = aead::encrypt_with_nonce(self.aead.alg, kek, nonce, &aad, plaintext)?;
        self.aead.ciphertext = STANDARD.encode(&sealed.ciphertext);
        self.aead.tag = Some(STANDARD.encode(sealed.tag));
        Ok(())
    }

    /// Seal a [`SeedPayload`] with a fresh CSPRNG nonce.
    pub fn seal_seed(&mut self, kek: &[u8; 32], payload: &SeedPayload) -> Result<()> {
        let encoded = payload.encode_zeroizing();
        self.seal(kek, &encoded[..])
    }

    /// Seal a [`SeedPayload`] with an explicit nonce.
    pub fn seal_seed_with_nonce(
        &mut self,
        kek: &[u8; 32],
        nonce: &[u8],
        payload: &SeedPayload,
    ) -> Result<()> {
        let encoded = payload.encode_zeroizing();
        self.seal_with_nonce(kek, nonce, &encoded[..])
    }

    /// Validate the envelope, rebuild the AAD and decrypt the payload.
    ///
    /// The algorithm is selected only from the validated `aead.alg` field. No
    /// fallback algorithm is attempted; authentication failure returns
    /// [`Error::AeadAuthenticationFailed`].
    pub fn open(&self, kek: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let aad = self.aad()?;
        let nonce = decode_b64("aead.nonce", &self.aead.nonce)?;
        let ciphertext = decode_b64("aead.ciphertext", &self.aead.ciphertext)?;

        match &self.aead.tag {
            Some(tag_b64) => {
                let tag_bytes = decode_b64("aead.tag", tag_b64)?;
                if tag_bytes.len() != AEAD_TAG_LEN {
                    return Err(Error::InvalidTagLength);
                }
                let mut tag = [0u8; AEAD_TAG_LEN];
                tag.copy_from_slice(&tag_bytes);
                let sealed = Sealed { ciphertext, tag };
                aead::decrypt(self.aead.alg, kek, &nonce, &aad, &sealed)
            }
            None => match self.aead.alg {
                AeadAlg::Aes256Gcm => Err(Error::InvalidEnvelopeField("aead.tag")),
                AeadAlg::XChaCha20Poly1305 => {
                    aead::decrypt_combined(self.aead.alg, kek, &nonce, &aad, &ciphertext)
                }
            },
        }
    }

    /// Validate, decrypt and decode the [`SeedPayload`].
    pub fn open_seed(&self, kek: &[u8; 32]) -> Result<SeedPayload> {
        let plaintext = self.open(kek)?;
        SeedPayload::decode(&plaintext[..])
    }

    /// Derive the KEK for this envelope from the payment PIN and factor outputs.
    ///
    /// Factor presence is checked against the envelope mode. The PIN is stretched
    /// with the Argon2id parameters and `salt_pin` stored in the envelope.
    pub fn derive_kek(
        &self,
        pin: &str,
        k_tee: Option<&[u8; 32]>,
        k_hw: Option<&[u8; 32]>,
    ) -> Result<Kek> {
        self.validate_static()?;
        kdf::validate_pin_policy(pin)?;
        let salt_pin = self.kdf.decode_salt_pin()?;
        let salt_kek = self.kdf.decode_salt_kek()?;
        let params = self.kdf.argon2_params()?;
        let k_pin = kdf::derive_pin(pin, &salt_pin, params)?;
        kdf::derive_kek(self.mode, k_tee, k_hw, &k_pin, &salt_kek)
    }

    /// Seal a seed payload by deriving the KEK from PIN and hardware factors.
    pub fn seal_seed_with_pin(
        &mut self,
        pin: &str,
        k_tee: Option<&[u8; 32]>,
        k_hw: Option<&[u8; 32]>,
        payload: &SeedPayload,
    ) -> Result<()> {
        let kek = self.derive_kek(pin, k_tee, k_hw)?;
        self.seal_seed(&kek, payload)
    }

    /// Deterministic variant of [`Envelope::seal_seed_with_pin`] with an explicit nonce.
    pub fn seal_seed_with_pin_and_nonce(
        &mut self,
        pin: &str,
        k_tee: Option<&[u8; 32]>,
        k_hw: Option<&[u8; 32]>,
        nonce: &[u8],
        payload: &SeedPayload,
    ) -> Result<()> {
        let kek = self.derive_kek(pin, k_tee, k_hw)?;
        self.seal_seed_with_nonce(&kek, nonce, payload)
    }

    /// Derive the KEK from PIN and factors, then open and decode the seed payload.
    pub fn unlock_seed(
        &self,
        pin: &str,
        k_tee: Option<&[u8; 32]>,
        k_hw: Option<&[u8; 32]>,
    ) -> Result<SeedPayload> {
        let kek = self.derive_kek(pin, k_tee, k_hw)?;
        self.open_seed(&kek)
    }

    /// Serialize to compact JSON after full validation.
    pub fn to_json_string(&self) -> Result<String> {
        self.validate()?;
        let json = serde_json::to_string(self).map_err(|_| Error::EnvelopeJsonEncodeFailed)?;
        if json.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(Error::EnvelopeTooLarge);
        }
        Ok(json)
    }

    /// Serialize to UTF-8 JSON bytes after full validation.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.to_json_string()?.into_bytes())
    }

    /// Parse and fully validate an envelope from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self> {
        if json.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(Error::EnvelopeTooLarge);
        }
        let envelope: Self = serde_json::from_str(json).map_err(|_| Error::InvalidEnvelopeJson)?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Parse and fully validate an envelope from UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(Error::EnvelopeTooLarge);
        }
        let envelope: Self =
            serde_json::from_slice(bytes).map_err(|_| Error::InvalidEnvelopeJson)?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Load and validate an envelope JSON file, reading at most the size limit.
    pub fn load_json_file(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path).map_err(|_| Error::Io)?;
        let mut limited = file.take((MAX_ENVELOPE_JSON_BYTES as u64) + 1);
        let mut bytes = Vec::new();
        limited.read_to_end(&mut bytes).map_err(|_| Error::Io)?;
        if bytes.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(Error::EnvelopeTooLarge);
        }
        Self::from_json_bytes(&bytes)
    }

    /// Validate and atomically write an envelope JSON file (temp file, fsync, rename).
    pub fn save_json_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let bytes = self.to_json_bytes()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path.file_name().ok_or(Error::Io)?;
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random).map_err(|_| Error::RandomnessFailed)?;
        let temp_path = parent.join(format!(
            ".{}.{}.tmp",
            file_name.to_string_lossy(),
            hex::encode(random)
        ));

        let write_result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            let mut file = options.open(&temp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(Error::Io);
        }
        if fs::rename(&temp_path, path).is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(Error::Io);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::SeedPayload;

    const SAMPLE_WALLET_ID: &str = "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e";
    const SAMPLE_ADDRESS: &str = "0x1111111111111111111111111111111111111111";
    const SAMPLE_PIN: &str = "correct horse battery staple";
    const SAMPLE_KEK: [u8; 32] = [0x5a; 32];
    const SAMPLE_SEED: [u8; 32] = [0xcd; 32];

    const AAD_VECTOR_HEX: &str = concat!(
        "a7617601636b6466a264686b6466a264696e666f736b702d77616c6c65742f6b656b2f61622f76316473616c747818454245",
        "53457851564668635947526f624842306548773d3d686172676f6e326964a4616d1920006170016174016473616c74781841",
        "414543417751464267634943516f4c4441304f44773d3d6461656164a263616c676b6165732d3235362d67636d656e6f6e63",
        "65704d4445794d7a51314e6a63344f546f37646d657461a46470617468706d2f3434272f3630272f30272f302f30656c6162",
        "656c6b4d61696e2057616c6c65746761646472657373782a3078313131313131313131313131313131313131313131313131",
        "31313131313131313131313131313131696372656174656441741a671db480646d6f64656f7465652b797562696b65792b70",
        "696e67666163746f7273a263746565a3686b6579416c696173706b702d77616c6c65742d7465652d76316b77726170706564",
        "4b7465657064334a686348426c5a4331726447566c6d73656375726974794c6576656c697374726f6e67626f786779756269",
        "6b6579a56473616c747818494345694979516c4a69636f4b536f724c4330754c773d3d666d6574686f64716669646f322d68",
        "6d61632d736563726574697472616e73706f7274636e66636c63726564656e7469616c49646859334a6c5a4330786d726571",
        "7569726573546f756368f56877616c6c65744964782061336631633064653962376534643261386636633165306233643561",
        "37633965",
    );

    fn b64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    fn sample_kdf(mode: Mode) -> KdfConfig {
        let salt_pin: Vec<u8> = (0u8..16).collect();
        let salt_kek: Vec<u8> = (0x10u8..0x20).collect();
        let params = Argon2Params::new(8_192, 1, 1).unwrap();
        KdfConfig::new(mode, params, &salt_pin, &salt_kek).unwrap()
    }

    fn sample_fido_factor() -> YubikeyFactor {
        let yubikey_salt: Vec<u8> = (0x20u8..0x30).collect();
        YubikeyFactor {
            method: YubikeyMethod::Fido2HmacSecret,
            credential_id: Some("Y3JlZC0x".to_owned()),
            salt: Some(b64(&yubikey_salt)),
            transport: YubikeyTransport::Nfc,
            requires_touch: true,
            slot: None,
            shard_ciphertext: None,
        }
    }

    fn sample_piv_factor() -> YubikeyFactor {
        YubikeyFactor {
            method: YubikeyMethod::PivRsa2048Oaep,
            credential_id: None,
            salt: None,
            transport: YubikeyTransport::Usb,
            requires_touch: true,
            slot: Some(YubikeySlot::Slot9d),
            shard_ciphertext: Some(b64(b"rsa-oaep-shard")),
        }
    }

    fn sample_factors(mode: Mode) -> Factors {
        Factors {
            tee: mode.requires_tee().then(|| TeeFactor {
                key_alias: "kp-wallet-tee-v1".to_owned(),
                security_level: SecurityLevel::StrongBox,
                wrapped_ktee: Some(b64(b"wrapped-ktee")),
            }),
            yubikey: mode.requires_yubikey().then(sample_fido_factor),
        }
    }

    fn sample_meta() -> Meta {
        Meta {
            address: SAMPLE_ADDRESS.to_owned(),
            path: "m/44'/60'/0'/0/0".to_owned(),
            created_at: 1_730_000_000,
            label: Some("Main Wallet".to_owned()),
        }
    }

    fn sample_envelope(mode: Mode, alg: AeadAlg) -> Envelope {
        Envelope::new(
            SAMPLE_WALLET_ID,
            mode,
            sample_kdf(mode),
            sample_factors(mode),
            sample_meta(),
            alg,
        )
        .unwrap()
    }

    fn sample_payload() -> SeedPayload {
        SeedPayload::new(&SAMPLE_SEED, Some(b"bip39-pass")).unwrap()
    }

    fn mode_factors(mode: Mode) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        (
            mode.requires_tee().then_some([0x11u8; 32]),
            mode.requires_yubikey().then_some([0x22u8; 32]),
        )
    }

    fn nonce_for(alg: AeadAlg, start: u8) -> Vec<u8> {
        (0..alg.nonce_len())
            .map(|index| start.wrapping_add(index as u8))
            .collect()
    }

    fn sealed_sample(mode: Mode, alg: AeadAlg) -> Envelope {
        let mut envelope = sample_envelope(mode, alg);
        let nonce = nonce_for(alg, 0x60);
        envelope
            .seal_seed_with_nonce(&SAMPLE_KEK, &nonce, &sample_payload())
            .unwrap();
        envelope
    }

    fn mutate_b64(value: &str, index: usize) -> String {
        let mut bytes = STANDARD.decode(value).unwrap();
        bytes[index] ^= 0x01;
        STANDARD.encode(bytes)
    }

    fn edit_json(json: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
        edit(&mut value);
        serde_json::to_string(&value).unwrap()
    }

    fn reverse_json_keys(value: &serde_json::Value) -> String {
        match value {
            serde_json::Value::Object(map) => {
                let parts: Vec<String> = map
                    .iter()
                    .rev()
                    .map(|(key, item)| {
                        format!(
                            "{}:{}",
                            serde_json::to_string(key).unwrap(),
                            reverse_json_keys(item)
                        )
                    })
                    .collect();
                format!("{{{}}}", parts.join(","))
            }
            serde_json::Value::Array(items) => {
                let parts: Vec<String> = items.iter().map(reverse_json_keys).collect();
                format!("[{}]", parts.join(","))
            }
            other => serde_json::to_string(other).unwrap(),
        }
    }

    #[test]
    fn aad_matches_known_vector() {
        let mut envelope = sample_envelope(Mode::TeeYubikeyPin, AeadAlg::Aes256Gcm);
        envelope.aead.nonce = b64(&nonce_for(AeadAlg::Aes256Gcm, 0x30));
        let aad = envelope.aad().unwrap();
        assert_eq!(hex::encode(&aad), AAD_VECTOR_HEX);
        assert_eq!(aad.len(), 554);
    }

    #[test]
    fn envelope_roundtrip_all_modes_and_algorithms() {
        for mode in Mode::ALL {
            for alg in AeadAlg::ALL {
                let mut envelope = sample_envelope(mode, alg);
                let nonce = nonce_for(alg, 0x70);
                envelope
                    .seal_seed_with_nonce(&SAMPLE_KEK, &nonce, &sample_payload())
                    .unwrap();
                assert_eq!(envelope.validate(), Ok(()));

                let opened = envelope.open_seed(&SAMPLE_KEK).unwrap();
                assert_eq!(opened.seed(), &SAMPLE_SEED[..]);
                assert_eq!(opened.passphrase(), Some(&b"bip39-pass"[..]));

                let json = envelope.to_json_string().unwrap();
                assert!(json.len() <= MAX_ENVELOPE_JSON_BYTES);
                let parsed = Envelope::from_json_str(&json).unwrap();
                assert_eq!(parsed, envelope);
                assert_eq!(parsed.aad().unwrap(), envelope.aad().unwrap());
                let reopened = parsed.open_seed(&SAMPLE_KEK).unwrap();
                assert_eq!(reopened.seed(), &SAMPLE_SEED[..]);
            }
        }
    }

    #[test]
    fn envelope_unlock_with_pin_and_factors_all_modes() {
        for mode in Mode::ALL {
            let (k_tee, k_hw) = mode_factors(mode);
            let mut envelope = sample_envelope(mode, AeadAlg::Aes256Gcm);
            envelope
                .seal_seed_with_pin_and_nonce(
                    SAMPLE_PIN,
                    k_tee.as_ref(),
                    k_hw.as_ref(),
                    &nonce_for(AeadAlg::Aes256Gcm, 0x80),
                    &sample_payload(),
                )
                .unwrap();

            let opened = envelope
                .unlock_seed(SAMPLE_PIN, k_tee.as_ref(), k_hw.as_ref())
                .unwrap();
            assert_eq!(opened.seed(), &SAMPLE_SEED[..]);
            assert_eq!(opened.passphrase(), Some(&b"bip39-pass"[..]));

            // Missing or forbidden factors are rejected before decryption.
            assert!(matches!(
                envelope.unlock_seed(SAMPLE_PIN, None, None),
                Err(Error::InvalidFactor)
            ));
            if mode == Mode::TeePin {
                assert!(matches!(
                    envelope.unlock_seed(SAMPLE_PIN, k_tee.as_ref(), Some(&[0x22; 32])),
                    Err(Error::InvalidFactor)
                ));
            } else if mode == Mode::YubikeyPin {
                assert!(matches!(
                    envelope.unlock_seed(SAMPLE_PIN, Some(&[0x11; 32]), k_hw.as_ref()),
                    Err(Error::InvalidFactor)
                ));
            }
        }
    }

    #[test]
    fn envelope_seal_random_nonce_roundtrip() {
        for alg in AeadAlg::ALL {
            let (k_tee, k_hw) = mode_factors(Mode::TeeYubikeyPin);
            let mut envelope = sample_envelope(Mode::TeeYubikeyPin, alg);
            envelope
                .seal_seed_with_pin(SAMPLE_PIN, k_tee.as_ref(), k_hw.as_ref(), &sample_payload())
                .unwrap();
            let nonce = STANDARD.decode(&envelope.aead.nonce).unwrap();
            assert_eq!(nonce.len(), alg.nonce_len());
            let opened = envelope
                .unlock_seed(SAMPLE_PIN, k_tee.as_ref(), k_hw.as_ref())
                .unwrap();
            assert_eq!(opened.seed(), &SAMPLE_SEED[..]);

            let mut second = sample_envelope(Mode::TeeYubikeyPin, alg);
            second.seal_seed(&SAMPLE_KEK, &sample_payload()).unwrap();
            assert_ne!(envelope.aead.nonce, second.aead.nonce);
        }
    }

    #[test]
    fn envelope_wrong_pin_and_wrong_factor_fail_closed() {
        let (k_tee, k_hw) = mode_factors(Mode::YubikeyPin);
        let mut envelope = sample_envelope(Mode::YubikeyPin, AeadAlg::Aes256Gcm);
        envelope
            .seal_seed_with_pin_and_nonce(
                SAMPLE_PIN,
                k_tee.as_ref(),
                k_hw.as_ref(),
                &nonce_for(AeadAlg::Aes256Gcm, 0x90),
                &sample_payload(),
            )
            .unwrap();

        assert!(matches!(
            envelope.unlock_seed("short", k_tee.as_ref(), k_hw.as_ref()),
            Err(Error::PinTooShort)
        ));

        let wrong_pin = "wrong horse battery staple";
        let error = match envelope.unlock_seed(wrong_pin, k_tee.as_ref(), k_hw.as_ref()) {
            Err(error) => error,
            Ok(_) => panic!("wrong PIN must fail"),
        };
        assert_eq!(error, Error::AeadAuthenticationFailed);
        assert!(!error.to_string().contains(wrong_pin));
        assert!(!error.to_string().contains("cd"));

        let wrong_hw = [0x23u8; 32];
        assert!(matches!(
            envelope.unlock_seed(SAMPLE_PIN, k_tee.as_ref(), Some(&wrong_hw)),
            Err(Error::AeadAuthenticationFailed)
        ));
        let parsed = Envelope::from_json_str(&envelope.to_json_string().unwrap()).unwrap();
        assert!(matches!(
            parsed.unlock_seed(wrong_pin, k_tee.as_ref(), k_hw.as_ref()),
            Err(Error::AeadAuthenticationFailed)
        ));
    }

    #[test]
    fn envelope_header_tamper_fails_authentication() {
        let base = sealed_sample(Mode::TeeYubikeyPin, AeadAlg::Aes256Gcm);
        let baseline = base.open_seed(&SAMPLE_KEK).unwrap();
        assert_eq!(baseline.seed(), &SAMPLE_SEED[..]);

        let mut tampered: Vec<Envelope> = Vec::new();

        let mut item = base.clone();
        item.wallet_id = "b3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e".to_owned();
        tampered.push(item);

        let mut item = base.clone();
        item.kdf.argon2id.salt = b64(&[0xaa; 16]);
        tampered.push(item);

        let mut item = base.clone();
        item.kdf.argon2id.m = 16_384;
        tampered.push(item);

        let mut item = base.clone();
        item.kdf.argon2id.t = 2;
        tampered.push(item);

        let mut item = base.clone();
        item.kdf.argon2id.p = 2;
        tampered.push(item);

        let mut item = base.clone();
        item.kdf.hkdf.salt = b64(&[0xbb; 16]);
        tampered.push(item);

        let mut item = base.clone();
        item.factors.tee.as_mut().unwrap().key_alias = "other-alias".to_owned();
        tampered.push(item);

        let mut item = base.clone();
        item.factors.tee.as_mut().unwrap().wrapped_ktee = Some(b64(b"other-wrapped"));
        tampered.push(item);

        let mut item = base.clone();
        item.factors.tee.as_mut().unwrap().security_level = SecurityLevel::Tee;
        tampered.push(item);

        let mut item = base.clone();
        item.factors.yubikey.as_mut().unwrap().transport = YubikeyTransport::Usb;
        tampered.push(item);

        let mut item = base.clone();
        item.factors.yubikey.as_mut().unwrap().credential_id = Some("Y3JlZC0y".to_owned());
        tampered.push(item);

        let mut item = base.clone();
        item.factors.yubikey.as_mut().unwrap().salt = Some(b64(&[0xcc; 16]));
        tampered.push(item);

        let mut item = base.clone();
        item.meta.address = "0x2222222222222222222222222222222222222222".to_owned();
        tampered.push(item);

        let mut item = base.clone();
        item.meta.path = "m/44'/60'/0'/1/0".to_owned();
        tampered.push(item);

        let mut item = base.clone();
        item.meta.created_at += 1;
        tampered.push(item);

        let mut item = base.clone();
        item.meta.label = Some("Other Wallet".to_owned());
        tampered.push(item);

        let mut item = base.clone();
        item.aead.nonce = b64(&nonce_for(AeadAlg::Aes256Gcm, 0x61));
        tampered.push(item);

        let mut item = base.clone();
        item.aead.ciphertext = mutate_b64(&item.aead.ciphertext, 0);
        tampered.push(item);

        let mut item = base.clone();
        item.aead.tag = Some(mutate_b64(item.aead.tag.as_deref().unwrap(), 0));
        tampered.push(item);

        let mut item = base.clone();
        item.mode = Mode::YubikeyPin;
        item.kdf.hkdf.info = HkdfInfo::B;
        item.factors.tee = None;
        tampered.push(item);

        let mut item = base.clone();
        item.mode = Mode::TeePin;
        item.kdf.hkdf.info = HkdfInfo::A;
        item.factors.yubikey = None;
        tampered.push(item);

        for item in &tampered {
            assert_eq!(item.validate(), Ok(()));
            assert!(
                matches!(item.open(&SAMPLE_KEK), Err(Error::AeadAuthenticationFailed)),
                "tampered envelope must fail authentication"
            );
        }
    }

    #[test]
    fn aad_is_independent_of_json_key_order() {
        let envelope = sealed_sample(Mode::TeeYubikeyPin, AeadAlg::Aes256Gcm);
        let json = envelope.to_json_string().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let reversed = reverse_json_keys(&value);
        assert_ne!(json, reversed);

        let original = Envelope::from_json_str(&json).unwrap();
        let reordered = Envelope::from_json_str(&reversed).unwrap();
        assert_eq!(original, reordered);
        assert_eq!(original.aad().unwrap(), reordered.aad().unwrap());
        assert_eq!(
            reordered.open_seed(&SAMPLE_KEK).unwrap().seed(),
            &SAMPLE_SEED[..]
        );
    }

    #[test]
    fn xchacha_tagless_combined_form_is_accepted() {
        let envelope = sealed_sample(Mode::TeePin, AeadAlg::XChaCha20Poly1305);
        let tag = STANDARD
            .decode(envelope.aead.tag.as_deref().unwrap())
            .unwrap();
        let mut combined = STANDARD.decode(&envelope.aead.ciphertext).unwrap();
        combined.extend_from_slice(&tag);

        let mut tagless = envelope.clone();
        tagless.aead.ciphertext = b64(&combined);
        tagless.aead.tag = None;
        assert_eq!(tagless.validate(), Ok(()));
        assert_eq!(tagless.aad().unwrap(), envelope.aad().unwrap());
        assert_eq!(
            tagless.open_seed(&SAMPLE_KEK).unwrap().seed(),
            &SAMPLE_SEED[..]
        );

        let mut short = tagless.clone();
        short.aead.ciphertext = b64(&[0x11; 15]);
        assert!(matches!(
            short.validate(),
            Err(Error::InvalidEnvelopeField("aead.ciphertext"))
        ));

        // AES-256-GCM must carry a detached tag.
        let mut aes = sealed_sample(Mode::TeePin, AeadAlg::Aes256Gcm);
        aes.aead.tag = None;
        assert!(matches!(
            aes.validate(),
            Err(Error::InvalidEnvelopeField("aead.tag"))
        ));
    }

    #[test]
    fn envelope_validates_piv_yubikey_factor() {
        let mut factors = sample_factors(Mode::YubikeyPin);
        factors.yubikey = Some(sample_piv_factor());
        let mut envelope = Envelope::new(
            SAMPLE_WALLET_ID,
            Mode::YubikeyPin,
            sample_kdf(Mode::YubikeyPin),
            factors,
            sample_meta(),
            AeadAlg::Aes256Gcm,
        )
        .unwrap();
        envelope
            .seal_seed_with_nonce(
                &SAMPLE_KEK,
                &nonce_for(AeadAlg::Aes256Gcm, 0x20),
                &sample_payload(),
            )
            .unwrap();
        assert_eq!(
            envelope.open_seed(&SAMPLE_KEK).unwrap().seed(),
            &SAMPLE_SEED[..]
        );
        let parsed = Envelope::from_json_str(&envelope.to_json_string().unwrap()).unwrap();
        assert_eq!(
            parsed.factors.yubikey.as_ref().unwrap().slot,
            Some(YubikeySlot::Slot9d)
        );
    }

    #[test]
    fn factor_validation_enforces_method_and_mode_rules() {
        let mut fido = sample_fido_factor();
        assert_eq!(fido.validate(), Ok(()));
        fido.requires_touch = false;
        assert!(matches!(
            fido.validate(),
            Err(Error::InvalidEnvelopeField("factors.yubikey.requiresTouch"))
        ));

        let mut fido = sample_fido_factor();
        fido.credential_id = None;
        assert!(matches!(
            fido.validate(),
            Err(Error::InvalidEnvelopeField(_))
        ));
        let mut fido = sample_fido_factor();
        fido.salt = None;
        assert!(fido.validate().is_err());
        let mut fido = sample_fido_factor();
        fido.credential_id = Some(String::new());
        assert!(fido.validate().is_err());
        let mut fido = sample_fido_factor();
        fido.salt = Some(String::new());
        assert!(fido.validate().is_err());

        let mut piv = sample_piv_factor();
        assert_eq!(piv.validate(), Ok(()));
        piv.slot = None;
        assert!(piv.validate().is_err());
        let mut piv = sample_piv_factor();
        piv.shard_ciphertext = None;
        assert!(piv.validate().is_err());
        let mut piv = sample_piv_factor();
        piv.shard_ciphertext = Some(String::new());
        assert!(piv.validate().is_err());

        let mut tee = TeeFactor {
            key_alias: "alias".to_owned(),
            security_level: SecurityLevel::Tee,
            wrapped_ktee: None,
        };
        assert_eq!(tee.validate(), Ok(()));
        tee.key_alias = String::new();
        assert!(tee.validate().is_err());

        // Mode / factor presence rules.
        let mut factors = sample_factors(Mode::TeePin);
        assert_eq!(factors.validate(Mode::TeePin), Ok(()));
        factors.yubikey = Some(sample_fido_factor());
        assert!(factors.validate(Mode::TeePin).is_err());

        let mut factors = sample_factors(Mode::YubikeyPin);
        factors.tee = Some(TeeFactor {
            key_alias: "alias".to_owned(),
            security_level: SecurityLevel::StrongBox,
            wrapped_ktee: None,
        });
        assert!(factors.validate(Mode::YubikeyPin).is_err());

        let mut factors = sample_factors(Mode::TeeYubikeyPin);
        factors.tee = None;
        assert!(factors.validate(Mode::TeeYubikeyPin).is_err());
        let mut factors = sample_factors(Mode::TeeYubikeyPin);
        factors.yubikey = None;
        assert!(factors.validate(Mode::TeeYubikeyPin).is_err());
    }

    #[test]
    fn unknown_version_is_rejected_everywhere() {
        let mut envelope = sealed_sample(Mode::TeePin, AeadAlg::Aes256Gcm);
        envelope.v = 2;
        assert_eq!(envelope.validate(), Err(Error::UnsupportedVersion(2)));
        assert_eq!(envelope.aad(), Err(Error::UnsupportedVersion(2)));
        assert!(matches!(
            envelope.open(&SAMPLE_KEK),
            Err(Error::UnsupportedVersion(2))
        ));

        let json = sealed_sample(Mode::TeePin, AeadAlg::Aes256Gcm)
            .to_json_string()
            .unwrap();
        let mutated = edit_json(&json, |value| {
            value["v"] = serde_json::Value::from(2);
        });
        assert!(matches!(
            Envelope::from_json_str(&mutated),
            Err(Error::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn json_rejects_unknown_fields_unknown_enums_and_wrong_types() {
        let base = sealed_sample(Mode::TeeYubikeyPin, AeadAlg::Aes256Gcm)
            .to_json_string()
            .unwrap();

        let cases: Vec<String> = vec![
            edit_json(&base, |v| {
                v.as_object_mut()
                    .unwrap()
                    .insert("extra".to_owned(), serde_json::Value::Bool(true));
            }),
            edit_json(&base, |v| {
                v["kdf"]["argon2id"]
                    .as_object_mut()
                    .unwrap()
                    .insert("extra".to_owned(), serde_json::Value::from(1));
            }),
            edit_json(&base, |v| {
                v["factors"]["tee"]
                    .as_object_mut()
                    .unwrap()
                    .insert("extra".to_owned(), serde_json::Value::from(1));
            }),
            edit_json(&base, |v| {
                v["meta"]
                    .as_object_mut()
                    .unwrap()
                    .insert("extra".to_owned(), serde_json::Value::from(1));
            }),
            edit_json(&base, |v| {
                v["aead"]
                    .as_object_mut()
                    .unwrap()
                    .insert("extra".to_owned(), serde_json::Value::from(1));
            }),
            edit_json(&base, |v| {
                v["mode"] = serde_json::Value::from("tee");
            }),
            edit_json(&base, |v| {
                v["aead"]["alg"] = serde_json::Value::from("aes-128-gcm");
            }),
            edit_json(&base, |v| {
                v["kdf"]["hkdf"]["info"] = serde_json::Value::from("kp-wallet/kek/x/v1");
            }),
            edit_json(&base, |v| {
                v["factors"]["tee"]["securityLevel"] = serde_json::Value::from("software");
            }),
            edit_json(&base, |v| {
                v["factors"]["yubikey"]["method"] = serde_json::Value::from("otp");
            }),
            edit_json(&base, |v| {
                v["kdf"]["argon2id"]["m"] = serde_json::Value::from(8192.5);
            }),
            edit_json(&base, |v| {
                v["meta"]["createdAt"] = serde_json::Value::from(-1);
            }),
            edit_json(&base, |v| {
                v["factors"]["tee"] = serde_json::Value::Null;
            }),
            edit_json(&base, |v| {
                v["meta"]["label"] = serde_json::Value::Null;
            }),
            edit_json(&base, |v| {
                v["meta"].as_object_mut().unwrap().remove("address");
            }),
        ];
        for case in cases {
            assert!(
                matches!(
                    Envelope::from_json_str(&case),
                    Err(Error::InvalidEnvelopeJson)
                ),
                "case must be rejected as invalid JSON envelope"
            );
        }

        let trailing = format!("{base}{{}}");
        assert!(matches!(
            Envelope::from_json_str(&trailing),
            Err(Error::InvalidEnvelopeJson)
        ));

        let duplicate = base.replacen("{\"v\":1", "{\"v\":1,\"v\":1", 1);
        assert_ne!(duplicate, base);
        assert!(matches!(
            Envelope::from_json_str(&duplicate),
            Err(Error::InvalidEnvelopeJson)
        ));
    }

    #[test]
    fn validation_rejects_semantic_mismatches_and_bad_fields() {
        let base = sealed_sample(Mode::TeeYubikeyPin, AeadAlg::Aes256Gcm);

        let mut item = base.clone();
        item.kdf.hkdf.info = HkdfInfo::A;
        assert_eq!(item.validate(), Err(Error::ModeInfoMismatch));

        let mut item = base.clone();
        item.kdf.argon2id.m = 8_191;
        assert_eq!(item.validate(), Err(Error::InvalidArgon2Params));

        let mut item = base.clone();
        item.kdf.argon2id.t = 0;
        assert_eq!(item.validate(), Err(Error::InvalidArgon2Params));

        let mut item = base.clone();
        item.kdf.argon2id.p = 0;
        assert_eq!(item.validate(), Err(Error::InvalidArgon2Params));

        let mut item = base.clone();
        item.kdf.argon2id.salt = b64(&[0x01; 8]);
        assert_eq!(item.validate(), Err(Error::InvalidSaltLength));

        let mut item = base.clone();
        item.kdf.hkdf.salt = b64(&[0x01; 20]);
        assert_eq!(item.validate(), Err(Error::InvalidSaltLength));

        let mut item = base.clone();
        item.kdf.argon2id.salt = "not base64!!".to_owned();
        assert!(matches!(
            item.validate(),
            Err(Error::InvalidBase64("kdf.argon2id.salt"))
        ));

        let mut item = base.clone();
        item.wallet_id = "A3F1C0DE9B7E4D2A8F6C1E0B3D5A7C9E".to_owned();
        assert_eq!(item.validate(), Err(Error::InvalidWalletId));

        let mut item = base.clone();
        item.wallet_id = "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9".to_owned();
        assert_eq!(item.validate(), Err(Error::InvalidWalletId));

        let mut item = base.clone();
        item.meta.address = "0x1234".to_owned();
        assert_eq!(item.validate(), Err(Error::InvalidMetadata));

        let mut item = base.clone();
        item.meta.path = "m".to_owned();
        assert_eq!(item.validate(), Err(Error::InvalidMetadata));

        let mut item = base.clone();
        item.meta.path = "m/44'/60'/0'/0/0x".to_owned();
        assert_eq!(item.validate(), Err(Error::InvalidMetadata));

        let mut item = base.clone();
        item.aead.nonce = b64(&[0x01; 11]);
        assert_eq!(item.validate(), Err(Error::InvalidNonceLength));

        let mut item = base.clone();
        item.aead.tag = Some(b64(&[0x01; 15]));
        assert_eq!(item.validate(), Err(Error::InvalidTagLength));

        let mut item = base.clone();
        item.aead.tag = None;
        assert!(matches!(
            item.validate(),
            Err(Error::InvalidEnvelopeField("aead.tag"))
        ));

        let mut item = base.clone();
        item.aead.ciphertext = String::new();
        assert!(matches!(
            item.validate(),
            Err(Error::InvalidBase64("aead.ciphertext"))
        ));

        let mut item = base;
        item.factors.tee.as_mut().unwrap().key_alias = String::new();
        assert!(item.validate().is_err());

        assert_eq!(
            decode_wallet_id(SAMPLE_WALLET_ID).unwrap(),
            [
                0xa3, 0xf1, 0xc0, 0xde, 0x9b, 0x7e, 0x4d, 0x2a, 0x8f, 0x6c, 0x1e, 0x0b, 0x3d, 0x5a,
                0x7c, 0x9e
            ]
        );
    }

    #[test]
    fn json_requires_aes_tag_but_accepts_null_wrapped_ktee() {
        let aes = sealed_sample(Mode::TeePin, AeadAlg::Aes256Gcm);
        let json = aes.to_json_string().unwrap();
        let no_tag = edit_json(&json, |value| {
            value["aead"].as_object_mut().unwrap().remove("tag");
        });
        assert!(matches!(
            Envelope::from_json_str(&no_tag),
            Err(Error::InvalidEnvelopeField("aead.tag"))
        ));

        let mut tee = TeeFactor {
            key_alias: "kp-wallet-tee-v1".to_owned(),
            security_level: SecurityLevel::StrongBox,
            wrapped_ktee: None,
        };
        let factors = Factors {
            tee: Some(tee.clone()),
            yubikey: None,
        };
        let mut envelope = Envelope::new(
            SAMPLE_WALLET_ID,
            Mode::TeePin,
            sample_kdf(Mode::TeePin),
            factors,
            sample_meta(),
            AeadAlg::Aes256Gcm,
        )
        .unwrap();
        envelope
            .seal_seed_with_nonce(
                &SAMPLE_KEK,
                &nonce_for(AeadAlg::Aes256Gcm, 0x22),
                &sample_payload(),
            )
            .unwrap();
        let json = envelope.to_json_string().unwrap();
        assert!(!json.contains("wrappedKtee"));
        let with_null = edit_json(&json, |value| {
            value["factors"]["tee"]["wrappedKtee"] = serde_json::Value::Null;
        });
        let parsed = Envelope::from_json_str(&with_null).unwrap();
        assert_eq!(parsed.factors.tee.as_ref().unwrap().wrapped_ktee, None);
        assert_eq!(parsed.aad().unwrap(), envelope.aad().unwrap());
        assert_eq!(
            parsed.open_seed(&SAMPLE_KEK).unwrap().seed(),
            &SAMPLE_SEED[..]
        );

        tee.key_alias = "other".to_owned();
        assert_ne!(tee, parsed.factors.tee.unwrap());
    }

    #[test]
    fn json_load_save_helpers_enforce_size_limits() {
        let envelope = sealed_sample(Mode::YubikeyPin, AeadAlg::XChaCha20Poly1305);
        let bytes = envelope.to_json_bytes().unwrap();
        assert_eq!(Envelope::from_json_bytes(&bytes).unwrap(), envelope);

        let oversized = " ".repeat(MAX_ENVELOPE_JSON_BYTES + 1);
        assert!(matches!(
            Envelope::from_json_str(&oversized),
            Err(Error::EnvelopeTooLarge)
        ));
        assert!(matches!(
            Envelope::from_json_bytes(oversized.as_bytes()),
            Err(Error::EnvelopeTooLarge)
        ));

        let mut suffix = [0u8; 8];
        getrandom::getrandom(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!(
            "kp-wallet-envelope-{}-{}.json",
            std::process::id(),
            hex::encode(suffix)
        ));
        envelope.save_json_file(&path).unwrap();
        let loaded = Envelope::load_json_file(&path).unwrap();
        assert_eq!(loaded, envelope);
        assert_eq!(
            loaded.open_seed(&SAMPLE_KEK).unwrap().seed(),
            &SAMPLE_SEED[..]
        );

        std::fs::write(&path, vec![b' '; MAX_ENVELOPE_JSON_BYTES + 1]).unwrap();
        assert!(matches!(
            Envelope::load_json_file(&path),
            Err(Error::EnvelopeTooLarge)
        ));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(Envelope::load_json_file(&path), Err(Error::Io)));
    }

    #[test]
    fn new_rejects_unknown_or_invalid_header_before_seal() {
        let entry = |mode: Mode, factors: Factors, meta: Meta| {
            Envelope::new(
                SAMPLE_WALLET_ID,
                mode,
                sample_kdf(mode),
                factors,
                meta,
                AeadAlg::Aes256Gcm,
            )
        };

        assert!(entry(Mode::TeePin, sample_factors(Mode::TeePin), sample_meta()).is_ok());
        assert!(matches!(
            entry(
                Mode::TeePin,
                sample_factors(Mode::YubikeyPin),
                sample_meta()
            ),
            Err(Error::InvalidEnvelopeField("factors"))
        ));
        let mut bad_meta = sample_meta();
        bad_meta.address = "not-an-address".to_owned();
        assert_eq!(
            entry(Mode::TeePin, sample_factors(Mode::TeePin), bad_meta),
            Err(Error::InvalidMetadata)
        );
        assert_eq!(
            Envelope::new(
                "DEADBEEF",
                Mode::TeePin,
                sample_kdf(Mode::TeePin),
                sample_factors(Mode::TeePin),
                sample_meta(),
                AeadAlg::Aes256Gcm
            ),
            Err(Error::InvalidWalletId)
        );
    }
}
