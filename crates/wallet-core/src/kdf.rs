//! Key derivation for the seed envelope.
//!
//! `pay_pin` is stretched with Argon2id. The 32-byte result is concatenated with
//! hardware and TEE factor outputs in a fixed order and run through HKDF-SHA256
//! with the mode-specific `info` string and `salt_kek`.

use std::fmt;
use std::str::FromStr;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Default Argon2id memory cost in KiB (128 MiB).
pub const ARGON2_DEFAULT_M_KIB: u32 = 131_072;
/// Default Argon2id time cost.
pub const ARGON2_DEFAULT_T: u32 = 3;
/// Default Argon2id parallelism.
pub const ARGON2_DEFAULT_P: u32 = 1;
/// Argon2id output length in bytes.
pub const ARGON2_OUTPUT_LEN: usize = 32;

/// Minimum accepted Argon2id memory cost in KiB (8 MiB).
pub const MIN_ARGON2_M_KIB: u32 = 8_192;
/// Maximum accepted Argon2id memory cost in KiB (1 GiB).
pub const MAX_ARGON2_M_KIB: u32 = 1_048_576;
/// Minimum accepted Argon2id time cost.
pub const MIN_ARGON2_T: u32 = 1;
/// Maximum accepted Argon2id time cost.
pub const MAX_ARGON2_T: u32 = 64;
/// Minimum accepted Argon2id parallelism.
pub const MIN_ARGON2_P: u32 = 1;
/// Maximum accepted Argon2id parallelism.
pub const MAX_ARGON2_P: u32 = 16;

/// v1 salt length in bytes for `salt_pin` and `salt_kek`.
pub const SALT_LEN: usize = 16;
/// Minimum salt length accepted by the generic Argon2id helper.
pub const MIN_ARGON2_SALT_LEN: usize = 8;
/// Maximum salt length accepted by the generic Argon2id helper.
pub const MAX_ARGON2_SALT_LEN: usize = 64;
/// Minimum payment PIN length in Unicode scalar values.
pub const MIN_PIN_CHARS: usize = 8;

/// HKDF info string for `tee+pin`.
pub const INFO_TEE_PIN: &str = "kp-wallet/kek/a/v1";
/// HKDF info string for `yubikey+pin`.
pub const INFO_YUBIKEY_PIN: &str = "kp-wallet/kek/b/v1";
/// HKDF info string for `tee+yubikey+pin`.
pub const INFO_TEE_YUBIKEY_PIN: &str = "kp-wallet/kek/ab/v1";

/// A 32-byte KEK held in a zeroizing wrapper.
pub type Kek = Zeroizing<[u8; 32]>;

/// Argon2id cost parameters for the PIN factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m: u32,
    /// Time cost (iterations).
    pub t: u32,
    /// Parallelism (lanes).
    pub p: u32,
}

impl Argon2Params {
    /// Default production parameters: `m=131072 KiB`, `t=3`, `p=1`.
    pub const DEFAULT: Self = Self {
        m: ARGON2_DEFAULT_M_KIB,
        t: ARGON2_DEFAULT_T,
        p: ARGON2_DEFAULT_P,
    };

    /// Construct and validate Argon2id parameters.
    pub fn new(m: u32, t: u32, p: u32) -> Result<Self> {
        let params = Self { m, t, p };
        params.validate()?;
        Ok(params)
    }

    /// Validate bounds: `m` in 8192..=1048576 KiB, `t` in 1..=64, `p` in 1..=16.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&self.m) {
            return Err(Error::InvalidArgon2Params);
        }
        if !(MIN_ARGON2_T..=MAX_ARGON2_T).contains(&self.t) {
            return Err(Error::InvalidArgon2Params);
        }
        if !(MIN_ARGON2_P..=MAX_ARGON2_P).contains(&self.p) {
            return Err(Error::InvalidArgon2Params);
        }
        Ok(())
    }

    /// Memory cost in bytes, computed without overflow.
    pub fn memory_bytes(&self) -> Option<u64> {
        u64::from(self.m).checked_mul(1024)
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Unlock mode. The mode fixes factor order and the HKDF `info` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Mode {
    /// TEE factor + payment PIN.
    #[serde(rename = "tee+pin")]
    TeePin,
    /// YubiKey factor + payment PIN.
    #[serde(rename = "yubikey+pin")]
    YubikeyPin,
    /// TEE factor + YubiKey factor + payment PIN.
    #[serde(rename = "tee+yubikey+pin")]
    TeeYubikeyPin,
}

impl Mode {
    /// All supported modes.
    pub const ALL: [Self; 3] = [Self::TeePin, Self::YubikeyPin, Self::TeeYubikeyPin];

    /// Exact JSON / wire string for the mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TeePin => "tee+pin",
            Self::YubikeyPin => "yubikey+pin",
            Self::TeeYubikeyPin => "tee+yubikey+pin",
        }
    }

    /// Parse a mode string.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "tee+pin" => Ok(Self::TeePin),
            "yubikey+pin" => Ok(Self::YubikeyPin),
            "tee+yubikey+pin" => Ok(Self::TeeYubikeyPin),
            _ => Err(Error::UnsupportedMode),
        }
    }

    /// HKDF info bound to this mode.
    pub const fn hkdf_info(self) -> HkdfInfo {
        match self {
            Self::TeePin => HkdfInfo::A,
            Self::YubikeyPin => HkdfInfo::B,
            Self::TeeYubikeyPin => HkdfInfo::Ab,
        }
    }

    /// Whether the mode requires the TEE factor.
    pub const fn requires_tee(self) -> bool {
        matches!(self, Self::TeePin | Self::TeeYubikeyPin)
    }

    /// Whether the mode requires the YubiKey factor.
    pub const fn requires_yubikey(self) -> bool {
        matches!(self, Self::YubikeyPin | Self::TeeYubikeyPin)
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Mode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// HKDF `info` values accepted by envelope v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HkdfInfo {
    /// `kp-wallet/kek/a/v1`, bound to `tee+pin`.
    #[serde(rename = "kp-wallet/kek/a/v1")]
    A,
    /// `kp-wallet/kek/b/v1`, bound to `yubikey+pin`.
    #[serde(rename = "kp-wallet/kek/b/v1")]
    B,
    /// `kp-wallet/kek/ab/v1`, bound to `tee+yubikey+pin`.
    #[serde(rename = "kp-wallet/kek/ab/v1")]
    Ab,
}

impl HkdfInfo {
    /// Exact info string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => INFO_TEE_PIN,
            Self::B => INFO_YUBIKEY_PIN,
            Self::Ab => INFO_TEE_YUBIKEY_PIN,
        }
    }

    /// Parse an HKDF info string.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            INFO_TEE_PIN => Ok(Self::A),
            INFO_YUBIKEY_PIN => Ok(Self::B),
            INFO_TEE_YUBIKEY_PIN => Ok(Self::Ab),
            _ => Err(Error::UnsupportedHkdfInfo),
        }
    }

    /// Mode paired with this info string.
    pub const fn mode(self) -> Mode {
        match self {
            Self::A => Mode::TeePin,
            Self::B => Mode::YubikeyPin,
            Self::Ab => Mode::TeeYubikeyPin,
        }
    }
}

impl fmt::Display for HkdfInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HkdfInfo {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Validate that `info` is the HKDF info bound to `mode`.
pub fn validate_mode_info(mode: Mode, info: HkdfInfo) -> Result<()> {
    if info == mode.hkdf_info() {
        Ok(())
    } else {
        Err(Error::ModeInfoMismatch)
    }
}

/// Validate the payment PIN format policy (minimum 8 Unicode scalar values).
///
/// The KDF itself accepts any UTF-8 string so test vectors and migration paths are
/// not constrained here; callers enforcing a payment PIN policy call this first.
pub fn validate_pin_policy(pin: &str) -> Result<()> {
    if pin.chars().count() < MIN_PIN_CHARS {
        return Err(Error::PinTooShort);
    }
    Ok(())
}

/// Derive the 32-byte PIN factor:
/// `Argon2id(pin_utf8, salt_pin, m, t, p, L=32)`.
pub fn derive_pin(pin: &str, salt_pin: &[u8], params: Argon2Params) -> Result<Zeroizing<[u8; 32]>> {
    params.validate()?;
    if !(MIN_ARGON2_SALT_LEN..=MAX_ARGON2_SALT_LEN).contains(&salt_pin.len()) {
        return Err(Error::InvalidSaltLength);
    }

    let argon2_params = Params::new(params.m, params.t, params.p, Some(ARGON2_OUTPUT_LEN))
        .map_err(|_| Error::InvalidArgon2Params)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut output = Zeroizing::new([0u8; ARGON2_OUTPUT_LEN]);
    argon2
        .hash_password_into(pin.as_bytes(), salt_pin, &mut output[..])
        .map_err(|_| Error::Argon2DerivationFailed)?;
    Ok(output)
}

/// Derive the PIN factor with the production defaults (`m=131072 KiB`, `t=3`, `p=1`).
pub fn derive_pin_default(pin: &str, salt_pin: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    derive_pin(pin, salt_pin, Argon2Params::DEFAULT)
}

/// Generic HKDF-SHA256 expand into `out`.
///
/// This is exposed for test vectors and fixed-width derivations. Envelope KEK
/// derivation must use [`derive_kek`], which fixes the info string per mode.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    if out.is_empty() {
        return Err(Error::HkdfExpandFailed);
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| Error::HkdfExpandFailed)
}

/// Derive the 32-byte KEK for `mode`.
///
/// The IKM concatenation order is fixed by the mode and is never caller-selectable:
/// - `tee+pin`: `k_tee || k_pin`
/// - `yubikey+pin`: `k_hw || k_pin`
/// - `tee+yubikey+pin`: `k_tee || k_hw || k_pin`
///
/// Passing a factor that the mode forbids, or omitting a required factor, returns
/// [`Error::InvalidFactor`]. The `info` is drawn from [`Mode::hkdf_info`].
pub fn derive_kek(
    mode: Mode,
    k_tee: Option<&[u8; 32]>,
    k_hw: Option<&[u8; 32]>,
    k_pin: &[u8; 32],
    salt_kek: &[u8],
) -> Result<Kek> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    match mode {
        Mode::TeePin => {
            let tee = k_tee.ok_or(Error::InvalidFactor)?;
            if k_hw.is_some() {
                return Err(Error::InvalidFactor);
            }
            ikm.extend_from_slice(&tee[..]);
        }
        Mode::YubikeyPin => {
            let hw = k_hw.ok_or(Error::InvalidFactor)?;
            if k_tee.is_some() {
                return Err(Error::InvalidFactor);
            }
            ikm.extend_from_slice(&hw[..]);
        }
        Mode::TeeYubikeyPin => {
            let tee = k_tee.ok_or(Error::InvalidFactor)?;
            let hw = k_hw.ok_or(Error::InvalidFactor)?;
            ikm.extend_from_slice(&tee[..]);
            ikm.extend_from_slice(&hw[..]);
        }
    }
    ikm.extend_from_slice(&k_pin[..]);

    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf_sha256(
        &ikm,
        salt_kek,
        mode.hkdf_info().as_str().as_bytes(),
        &mut kek[..],
    )?;
    Ok(kek)
}

/// `tee+pin` KEK: `HKDF-SHA256(k_tee || k_pin, salt_kek, "kp-wallet/kek/a/v1")`.
pub fn derive_kek_tee_pin(k_tee: &[u8; 32], k_pin: &[u8; 32], salt_kek: &[u8]) -> Result<Kek> {
    derive_kek(Mode::TeePin, Some(k_tee), None, k_pin, salt_kek)
}

/// `yubikey+pin` KEK: `HKDF-SHA256(k_hw || k_pin, salt_kek, "kp-wallet/kek/b/v1")`.
pub fn derive_kek_yubikey_pin(k_hw: &[u8; 32], k_pin: &[u8; 32], salt_kek: &[u8]) -> Result<Kek> {
    derive_kek(Mode::YubikeyPin, None, Some(k_hw), k_pin, salt_kek)
}

/// `tee+yubikey+pin` KEK: `HKDF-SHA256(k_tee || k_hw || k_pin, salt_kek, "kp-wallet/kek/ab/v1")`.
pub fn derive_kek_tee_yubikey_pin(
    k_tee: &[u8; 32],
    k_hw: &[u8; 32],
    k_pin: &[u8; 32],
    salt_kek: &[u8],
) -> Result<Kek> {
    derive_kek(
        Mode::TeeYubikeyPin,
        Some(k_tee),
        Some(k_hw),
        k_pin,
        salt_kek,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_salt() -> Vec<u8> {
        (0u8..16).collect()
    }

    #[test]
    fn argon2id_reduced_params_known_vector() {
        let salt = test_salt();
        let params = Argon2Params::new(8_192, 3, 1).unwrap();
        let out = derive_pin("correct horse battery staple", &salt, params).unwrap();
        assert_eq!(
            hex::encode(&out[..]),
            "947312f62e4ac86f63c9b622f147b0061846739f53dd00f2d2236cd03db413ac"
        );
    }

    #[test]
    fn argon2id_utf8_pin_known_vector() {
        let salt = test_salt();
        let params = Argon2Params::new(8_192, 3, 1).unwrap();
        let out = derive_pin("口令-12345678", &salt, params).unwrap();
        assert_eq!(
            hex::encode(&out[..]),
            "29945646bf9cbe438cdb1f4dfedf9c97a53b95093a649dc0a8a55e8fb688d44f"
        );
    }

    #[test]
    fn argon2id_default_params_known_vector() {
        let salt = test_salt();
        let out = derive_pin_default("correct horse battery staple", &salt).unwrap();
        assert_eq!(
            hex::encode(&out[..]),
            "04bcda12921de9eb356711dc2c45129dc5f56b330f232cbbb683f5dd83a0736c"
        );
    }

    #[test]
    fn argon2id_wrong_pin_changes_output() {
        let salt = test_salt();
        let params = Argon2Params::new(8_192, 1, 1).unwrap();
        let a = derive_pin("correct horse battery staple", &salt, params).unwrap();
        let b = derive_pin("correct horse battery stapler", &salt, params).unwrap();
        assert_ne!(&a[..], &b[..]);
    }

    #[test]
    fn argon2id_param_bounds_are_enforced() {
        assert_eq!(
            Argon2Params::new(8_191, 3, 1),
            Err(Error::InvalidArgon2Params)
        );
        assert_eq!(
            Argon2Params::new(8_192, 0, 1),
            Err(Error::InvalidArgon2Params)
        );
        assert_eq!(
            Argon2Params::new(8_192, 3, 0),
            Err(Error::InvalidArgon2Params)
        );
        assert_eq!(
            Argon2Params::new(MAX_ARGON2_M_KIB + 1, 3, 1),
            Err(Error::InvalidArgon2Params)
        );
        assert_eq!(
            Argon2Params::new(8_192, MAX_ARGON2_T + 1, 1),
            Err(Error::InvalidArgon2Params)
        );
        assert_eq!(
            Argon2Params::new(8_192, 3, MAX_ARGON2_P + 1),
            Err(Error::InvalidArgon2Params)
        );
        assert!(Argon2Params::new(8_192, 1, 1).is_ok());
        assert!(Argon2Params::new(MAX_ARGON2_M_KIB, MAX_ARGON2_T, MAX_ARGON2_P).is_ok());
        assert_eq!(Argon2Params::DEFAULT.m, 131_072);
        assert_eq!(Argon2Params::DEFAULT.t, 3);
        assert_eq!(Argon2Params::DEFAULT.p, 1);
        assert_eq!(Argon2Params::DEFAULT.memory_bytes(), Some(134_217_728));
    }

    #[test]
    fn argon2id_salt_length_is_bounded() {
        let params = Argon2Params::new(8_192, 1, 1).unwrap();
        assert!(matches!(
            derive_pin("correct horse battery staple", &[0u8; 7], params),
            Err(Error::InvalidSaltLength)
        ));
        assert!(matches!(
            derive_pin("correct horse battery staple", &[0u8; 65], params),
            Err(Error::InvalidSaltLength)
        ));
    }

    #[test]
    fn hkdf_rfc5869_test_case_1() {
        let ikm = vec![0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn kek_derivation_known_vectors_and_ikm_order() {
        let k_tee = [0x11u8; 32];
        let k_hw = [0x22u8; 32];
        let k_pin = [0x33u8; 32];
        let salt_kek = test_salt();

        let a = derive_kek_tee_pin(&k_tee, &k_pin, &salt_kek).unwrap();
        assert_eq!(
            hex::encode(&a[..]),
            "fd571cd4e4f09124c5bf2e6957d34f5c41528992513f0654d56a51c7db90e6fe"
        );

        let b = derive_kek_yubikey_pin(&k_hw, &k_pin, &salt_kek).unwrap();
        assert_eq!(
            hex::encode(&b[..]),
            "96cdb51cffeacdc511107b6050910930e52cd1fb2b12f95bd93285874dda7549"
        );

        let ab = derive_kek_tee_yubikey_pin(&k_tee, &k_hw, &k_pin, &salt_kek).unwrap();
        assert_eq!(
            hex::encode(&ab[..]),
            "6b76e4912b5fcb954a52fca914e733a2d3cf544e47411e7b0201141bc6726eb9"
        );

        // Swapping factor order must change the KEK.
        let swapped = derive_kek(
            Mode::TeeYubikeyPin,
            Some(&k_hw),
            Some(&k_tee),
            &k_pin,
            &salt_kek,
        )
        .unwrap();
        assert_ne!(&ab[..], &swapped[..]);
        assert_ne!(&a[..], &b[..]);
    }

    #[test]
    fn kek_derivation_rejects_wrong_factor_combinations() {
        let k_tee = [0x11u8; 32];
        let k_hw = [0x22u8; 32];
        let k_pin = [0x33u8; 32];
        let salt = test_salt();

        assert!(matches!(
            derive_kek(Mode::TeePin, None, None, &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
        assert!(matches!(
            derive_kek(Mode::TeePin, Some(&k_tee), Some(&k_hw), &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
        assert!(matches!(
            derive_kek(Mode::YubikeyPin, None, None, &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
        assert!(matches!(
            derive_kek(Mode::YubikeyPin, Some(&k_tee), Some(&k_hw), &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
        assert!(matches!(
            derive_kek(Mode::TeeYubikeyPin, Some(&k_tee), None, &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
        assert!(matches!(
            derive_kek(Mode::TeeYubikeyPin, None, Some(&k_hw), &k_pin, &salt),
            Err(Error::InvalidFactor)
        ));
    }

    #[test]
    fn mode_info_pairing_is_exact() {
        assert_eq!(Mode::TeePin.hkdf_info(), HkdfInfo::A);
        assert_eq!(Mode::YubikeyPin.hkdf_info(), HkdfInfo::B);
        assert_eq!(Mode::TeeYubikeyPin.hkdf_info(), HkdfInfo::Ab);
        assert_eq!(HkdfInfo::A.mode(), Mode::TeePin);
        assert_eq!(HkdfInfo::B.mode(), Mode::YubikeyPin);
        assert_eq!(HkdfInfo::Ab.mode(), Mode::TeeYubikeyPin);
        assert_eq!(Mode::parse("tee+pin"), Ok(Mode::TeePin));
        assert_eq!(Mode::parse("yubikey+pin"), Ok(Mode::YubikeyPin));
        assert_eq!(Mode::parse("tee+yubikey+pin"), Ok(Mode::TeeYubikeyPin));
        assert_eq!(Mode::parse("tee"), Err(Error::UnsupportedMode));
        assert_eq!(
            HkdfInfo::parse("kp-wallet/kek/x/v1"),
            Err(Error::UnsupportedHkdfInfo)
        );
        assert_eq!(HkdfInfo::parse("kp-wallet/kek/ab/v1"), Ok(HkdfInfo::Ab));
        assert!(Mode::TeePin.requires_tee());
        assert!(!Mode::TeePin.requires_yubikey());
        assert!(!Mode::YubikeyPin.requires_tee());
        assert!(Mode::YubikeyPin.requires_yubikey());
        assert!(Mode::TeeYubikeyPin.requires_tee());
        assert!(Mode::TeeYubikeyPin.requires_yubikey());
        assert_eq!(validate_mode_info(Mode::TeePin, HkdfInfo::A), Ok(()));
        assert_eq!(
            validate_mode_info(Mode::TeePin, HkdfInfo::B),
            Err(Error::ModeInfoMismatch)
        );
        assert_eq!(
            validate_mode_info(Mode::YubikeyPin, HkdfInfo::Ab),
            Err(Error::ModeInfoMismatch)
        );
        assert_eq!(
            validate_mode_info(Mode::TeeYubikeyPin, HkdfInfo::Ab),
            Ok(())
        );
    }

    #[test]
    fn pin_policy_requires_eight_scalar_values() {
        assert_eq!(validate_pin_policy("1234567"), Err(Error::PinTooShort));
        assert!(validate_pin_policy("12345678").is_ok());
        assert!(validate_pin_policy("口令口令口令口令").is_ok());
        assert_eq!(
            validate_pin_policy("口令口令口令口"),
            Err(Error::PinTooShort)
        );
    }
}
