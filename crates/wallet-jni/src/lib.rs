//! JNI bridge for the KP Wallet Android signer.
//!
//! Exposes the static native methods of
//! `com.kpwallet.signer.core.NativeCore` to Kotlin. All JSON-level behavior
//! lives in [`bridge`] and is exercised on the host without a JVM; the JNI
//! wrappers only convert Java strings, catch panics and never log inputs.

#![deny(unsafe_code)]

pub mod bridge {
    use serde::Serialize;
    use wallet_chain::address::to_eip55_checksum;
    use wallet_chain::bip32::derive_eth_account;
    use wallet_chain::mnemonic::{
        generate_mnemonic as chain_generate_mnemonic, mnemonic_from_entropy, mnemonic_to_seed_24,
        mnemonic_to_seed_for_vectors, validate_mnemonic as chain_validate_mnemonic, word_count,
    };
    use wallet_chain::tx::{legacy_signing_hash, recover_signer, sign_legacy, LegacyTransaction};
    use wallet_core::kdf::validate_pin_policy;
    use wallet_core::{
        AeadAlg, Argon2Params, Envelope, Error as CoreError, Factors, KdfConfig, Meta, Mode,
        SecurityLevel, SeedPayload, TeeFactor,
    };
    use zeroize::Zeroizing;

    /// Malformed or invalid envelope JSON.
    pub const INVALID_ENVELOPE: &str = "INVALID_ENVELOPE";
    /// AEAD authentication failed (wrong PIN / TEE key or tampered payload).
    pub const AEAD_FAILED: &str = "AEAD_FAILED";
    /// Derived account does not match the envelope account metadata.
    pub const ACCOUNT_MISMATCH: &str = "ACCOUNT_MISMATCH";
    /// Payment PIN is shorter than the wallet policy minimum.
    pub const INVALID_PIN: &str = "INVALID_PIN";
    /// Malformed argument (index, hex key, mnemonic, missing label input).
    pub const BAD_INPUT: &str = "BAD_INPUT";
    /// Unexpected internal failure (RNG, KDF or serialization).
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";

    const SELF_TEST_NAMES: [&str; 4] = ["bip39", "bip32", "eip155", "envelope"];

    #[derive(Serialize)]
    struct SelfTestResponse<'a> {
        ok: bool,
        count: usize,
        tests: &'a [&'a str],
    }

    #[derive(Serialize)]
    struct MnemonicResponse {
        ok: bool,
        mnemonic: String,
        words: usize,
    }

    #[derive(Serialize)]
    struct DeriveAccountResponse {
        ok: bool,
        index: u32,
        path: String,
        address: String,
        #[serde(rename = "addressEip55")]
        address_eip55: String,
    }

    #[derive(Serialize)]
    struct SealResponse {
        ok: bool,
        envelope: String,
    }

    #[derive(Serialize)]
    struct UnlockWalletResponse {
        ok: bool,
        index: u32,
        address: String,
        #[serde(rename = "addressEip55")]
        address_eip55: String,
        path: String,
    }

    /// Serialize the canonical error object. `code` is always a static ASCII
    /// code, so no caller input can enter the JSON.
    pub fn error_json(code: &'static str) -> String {
        format!(r#"{{"ok":false,"error":"{code}"}}"#)
    }

    fn serialize_response<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap_or_else(|_| error_json(INTERNAL_ERROR))
    }

    fn valid_index(index: i64) -> Option<u32> {
        u32::try_from(index)
            .ok()
            .filter(|value| *value < 0x8000_0000)
    }

    fn parse_k_tee_hex(value: &str) -> Option<Zeroizing<[u8; 32]>> {
        if value.len() != 64 {
            return None;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(value, &mut key[..]).ok()?;
        Some(key)
    }

    fn map_unlock_error(error: CoreError) -> &'static str {
        match error {
            CoreError::PinTooShort => INVALID_PIN,
            CoreError::AeadAuthenticationFailed => AEAD_FAILED,
            CoreError::Argon2DerivationFailed
            | CoreError::HkdfExpandFailed
            | CoreError::RandomnessFailed
            | CoreError::AeadEncryptionFailed
            | CoreError::EnvelopeJsonEncodeFailed
            | CoreError::CborEncodeFailed
            | CoreError::Io => INTERNAL_ERROR,
            _ => INVALID_ENVELOPE,
        }
    }

    /// Run the deterministic self-test vectors and report their names.
    pub fn self_test() -> String {
        let checks = [
            check_bip39(),
            check_bip32(),
            check_eip155(),
            check_envelope(),
        ];
        if checks.iter().all(|ok| *ok) {
            let response = SelfTestResponse {
                ok: true,
                count: SELF_TEST_NAMES.len(),
                tests: &SELF_TEST_NAMES,
            };
            serialize_response(&response)
        } else {
            error_json(INTERNAL_ERROR)
        }
    }

    fn check_bip39() -> bool {
        const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        const TREZOR_SEED: &str = "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8";

        let phrase = match mnemonic_from_entropy(&[0u8; 32]) {
            Ok(phrase) => phrase,
            Err(_) => return false,
        };
        if phrase != PHRASE
            || word_count(&phrase) != 24
            || chain_validate_mnemonic(&phrase).is_err()
        {
            return false;
        }
        match mnemonic_to_seed_24(&phrase, "TREZOR") {
            Ok(seed) => hex::encode(&seed[..]) == TREZOR_SEED,
            Err(_) => false,
        }
    }

    fn check_bip32() -> bool {
        const HARDHAT_PHRASE: &str = "test test test test test test test test test test test junk";
        const EXPECTED_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

        let seed = match mnemonic_to_seed_for_vectors(HARDHAT_PHRASE, "") {
            Ok(seed) => seed,
            Err(_) => return false,
        };
        match derive_eth_account(&seed[..], 0) {
            Ok(account) => {
                account.address_eip55 == EXPECTED_ADDRESS
                    && account.path == "m/44'/60'/0'/0/0"
                    && hex::encode(account.address) == "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
            }
            Err(_) => false,
        }
    }

    fn check_eip155() -> bool {
        const KEY_HEX: &str = "4646464646464646464646464646464646464646464646464646464646464646";
        const EXPECTED_DIGEST: &str =
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53";
        const EXPECTED_RAW: &str = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
        const EXPECTED_HASH: &str =
            "33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788";
        const EXPECTED_SIGNER: &str = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F";

        let mut key = Zeroizing::new([0u8; 32]);
        if hex::decode_to_slice(KEY_HEX, &mut key[..]).is_err() {
            return false;
        }
        let tx = LegacyTransaction {
            chain_id: 1,
            nonce: 9,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            to: Some([0x35u8; 20]),
            value: 1_000_000_000_000_000_000,
            data: Vec::new(),
        };
        let digest = match legacy_signing_hash(&tx) {
            Ok(digest) => digest,
            Err(_) => return false,
        };
        if hex::encode(digest) != EXPECTED_DIGEST {
            return false;
        }
        let signed = match sign_legacy(&tx, &key) {
            Ok(signed) => signed,
            Err(_) => return false,
        };
        if hex::encode(&signed.raw) != EXPECTED_RAW || hex::encode(signed.hash) != EXPECTED_HASH {
            return false;
        }
        let recovered = match recover_signer(&digest, signed.y_parity, &signed.r, &signed.s) {
            Ok(address) => address,
            Err(_) => return false,
        };
        to_eip55_checksum(&recovered) == EXPECTED_SIGNER
    }

    fn check_envelope() -> bool {
        const WALLET_ID: &str = "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e";
        const ADDRESS: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";
        const PATH: &str = "m/44'/60'/0'/0/0";
        const PIN: &str = "self-test-pin";

        let seed = [0x5au8; 64];
        let payload = match SeedPayload::new(&seed, None) {
            Ok(payload) => payload,
            Err(_) => return false,
        };
        let params = match Argon2Params::new(131_072, 3, 1) {
            Ok(params) => params,
            Err(_) => return false,
        };
        let kdf = match KdfConfig::new(Mode::TeePin, params, &[0x11u8; 16], &[0x22u8; 16]) {
            Ok(kdf) => kdf,
            Err(_) => return false,
        };
        let factors = Factors {
            tee: Some(TeeFactor {
                key_alias: "kp-wallet-tee-v1".to_owned(),
                security_level: SecurityLevel::Tee,
                wrapped_ktee: Some("c2VsZi10ZXN0".to_owned()),
            }),
            yubikey: None,
        };
        let meta = Meta {
            address: ADDRESS.to_owned(),
            path: PATH.to_owned(),
            created_at: 0,
            label: Some("self-test".to_owned()),
        };
        let mut envelope = match Envelope::new(
            WALLET_ID,
            Mode::TeePin,
            kdf,
            factors,
            meta,
            AeadAlg::Aes256Gcm,
        ) {
            Ok(envelope) => envelope,
            Err(_) => return false,
        };
        let k_tee = [0x33u8; 32];
        if envelope
            .seal_seed_with_pin_and_nonce(PIN, Some(&k_tee), None, &[0x44u8; 12], &payload)
            .is_err()
        {
            return false;
        }
        let json = match envelope.to_json_string() {
            Ok(json) => json,
            Err(_) => return false,
        };
        let parsed = match Envelope::from_json_str(&json) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        let opened = match parsed.unlock_seed(PIN, Some(&k_tee), None) {
            Ok(opened) => opened,
            Err(_) => return false,
        };
        opened.seed() == &seed[..]
            && opened.passphrase().is_none()
            && parsed.meta.address == ADDRESS
            && parsed.meta.path == PATH
    }

    /// Generate a fresh 24-word English BIP39 mnemonic.
    pub fn generate_mnemonic() -> String {
        match chain_generate_mnemonic() {
            Ok(mnemonic) => {
                let words = word_count(&mnemonic);
                serialize_response(&MnemonicResponse {
                    ok: true,
                    mnemonic,
                    words,
                })
            }
            Err(_) => error_json(INTERNAL_ERROR),
        }
    }

    /// Validate an English 24-word BIP39 mnemonic with checksum.
    pub fn validate_mnemonic(phrase: &str) -> bool {
        chain_validate_mnemonic(phrase).is_ok()
    }

    /// Derive the EVM account at `m/44'/60'/0'/0/{index}` for a 24-word phrase.
    pub fn derive_account(mnemonic: &str, passphrase: &str, index: i64) -> String {
        let index = match valid_index(index) {
            Some(index) => index,
            None => return error_json(BAD_INPUT),
        };
        let seed = match mnemonic_to_seed_24(mnemonic, passphrase) {
            Ok(seed) => seed,
            Err(_) => return error_json(BAD_INPUT),
        };
        let account = match derive_eth_account(&seed[..], index) {
            Ok(account) => account,
            Err(_) => return error_json(BAD_INPUT),
        };
        let response = DeriveAccountResponse {
            ok: true,
            index: account.index,
            path: account.path,
            address: format!("0x{}", hex::encode(account.address)),
            address_eip55: account.address_eip55,
        };
        serialize_response(&response)
    }

    /// Seal the BIP39 seed into a `tee+pin` envelope.
    ///
    /// The wallet id is always generated from 16 random bytes; the
    /// `_wallet_id` argument is accepted for the Kotlin call contract but not
    /// trusted or embedded.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_wallet(
        _wallet_id: &str,
        mnemonic: &str,
        passphrase: &str,
        pin: &str,
        k_tee_hex: &str,
        wrapped_ktee_b64: &str,
        security_level: &str,
        label: &str,
        created_at: i64,
    ) -> String {
        if validate_pin_policy(pin).is_err() {
            return error_json(INVALID_PIN);
        }
        let k_tee = match parse_k_tee_hex(k_tee_hex) {
            Some(k_tee) => k_tee,
            None => return error_json(BAD_INPUT),
        };
        if wrapped_ktee_b64.is_empty() {
            return error_json(BAD_INPUT);
        }
        let created_at = match u64::try_from(created_at) {
            Ok(created_at) => created_at,
            Err(_) => return error_json(BAD_INPUT),
        };
        let seed = match mnemonic_to_seed_24(mnemonic, passphrase) {
            Ok(seed) => seed,
            Err(_) => return error_json(BAD_INPUT),
        };
        let account = match derive_eth_account(&seed[..], 0) {
            Ok(account) => account,
            Err(_) => return error_json(INTERNAL_ERROR),
        };
        let payload = match SeedPayload::new(&seed[..], None) {
            Ok(payload) => payload,
            Err(_) => return error_json(INTERNAL_ERROR),
        };

        let mut random = [0u8; 48];
        if getrandom::getrandom(&mut random).is_err() {
            return error_json(INTERNAL_ERROR);
        }
        let wallet_id = hex::encode(&random[..16]);
        let params = match Argon2Params::new(131_072, 3, 1) {
            Ok(params) => params,
            Err(_) => return error_json(INTERNAL_ERROR),
        };
        let kdf = match KdfConfig::new(Mode::TeePin, params, &random[16..32], &random[32..48]) {
            Ok(kdf) => kdf,
            Err(_) => return error_json(INTERNAL_ERROR),
        };
        let security_level = if security_level == "strongbox" {
            SecurityLevel::StrongBox
        } else {
            SecurityLevel::Tee
        };
        let factors = Factors {
            tee: Some(TeeFactor {
                key_alias: "kp-wallet-tee-v1".to_owned(),
                security_level,
                wrapped_ktee: Some(wrapped_ktee_b64.to_owned()),
            }),
            yubikey: None,
        };
        let meta = Meta {
            address: format!("0x{}", hex::encode(account.address)),
            path: account.path,
            created_at,
            label: if label.is_empty() {
                None
            } else {
                Some(label.to_owned())
            },
        };
        let mut envelope = match Envelope::new(
            wallet_id,
            Mode::TeePin,
            kdf,
            factors,
            meta,
            AeadAlg::Aes256Gcm,
        ) {
            Ok(envelope) => envelope,
            Err(_) => return error_json(INTERNAL_ERROR),
        };
        if let Err(error) = envelope.seal_seed_with_pin(pin, Some(&k_tee), None, &payload) {
            return error_json(if matches!(error, CoreError::PinTooShort) {
                INVALID_PIN
            } else {
                INTERNAL_ERROR
            });
        }
        match envelope.to_json_string() {
            Ok(json) => serialize_response(&SealResponse {
                ok: true,
                envelope: json,
            }),
            Err(CoreError::EnvelopeTooLarge) => error_json(BAD_INPUT),
            Err(_) => error_json(INTERNAL_ERROR),
        }
    }

    /// Unlock an envelope, derive `index` from the recovered seed and check
    /// that both the address and derivation path match the envelope metadata.
    pub fn unlock_wallet(envelope_json: &str, pin: &str, k_tee_hex: &str, index: i64) -> String {
        let envelope = match Envelope::from_json_str(envelope_json) {
            Ok(envelope) => envelope,
            Err(_) => return error_json(INVALID_ENVELOPE),
        };
        let k_tee = match parse_k_tee_hex(k_tee_hex) {
            Some(k_tee) => k_tee,
            None => return error_json(BAD_INPUT),
        };
        let index = match valid_index(index) {
            Some(index) => index,
            None => return error_json(BAD_INPUT),
        };
        let payload = match envelope.unlock_seed(pin, Some(&k_tee), None) {
            Ok(payload) => payload,
            Err(error) => return error_json(map_unlock_error(error)),
        };
        let account = match derive_eth_account(payload.seed(), index) {
            Ok(account) => account,
            Err(_) => return error_json(ACCOUNT_MISMATCH),
        };
        let derived_address = format!("0x{}", hex::encode(account.address));
        if account.path != envelope.meta.path
            || !derived_address.eq_ignore_ascii_case(&envelope.meta.address)
        {
            return error_json(ACCOUNT_MISMATCH);
        }
        let response = UnlockWalletResponse {
            ok: true,
            index: account.index,
            address: derived_address,
            address_eip55: account.address_eip55,
            path: account.path,
        };
        serialize_response(&response)
    }
}

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use zeroize::Zeroizing;

/// Decode a Java string from JNI modified UTF-8 (CESU-8). A null reference or
/// malformed modified UTF-8 yields `None`; the caller maps it to `BAD_INPUT`
/// or `false`.
fn read_java_string<'local>(
    env: &mut JNIEnv<'local>,
    input: &JString<'local>,
) -> Option<Zeroizing<String>> {
    if input.as_raw().is_null() {
        return None;
    }
    let java_str = env.get_string(input).ok()?;
    let decoded = cesu8::from_java_cesu8(java_str.to_bytes()).ok()?;
    Some(Zeroizing::new(decoded.into_owned()))
}

fn jni_json(env: &JNIEnv<'_>, json: &str) -> jstring {
    match env.new_string(json) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Run `body` with a mutable JNI environment, catching panics and converting
/// the returned JSON string to a Java string. Any panic becomes the static
/// `INTERNAL_ERROR` JSON object and never unwinds into the JVM.
fn guarded_jstring<'local, F>(mut env: JNIEnv<'local>, body: F) -> jstring
where
    F: FnOnce(&mut JNIEnv<'local>) -> Result<String, &'static str>,
{
    let outcome = catch_unwind(AssertUnwindSafe(|| match body(&mut env) {
        Ok(json) => jni_json(&env, &json),
        Err(code) => jni_json(&env, &bridge::error_json(code)),
    }));
    match outcome {
        Ok(pointer) => pointer,
        Err(_) => {
            let json = bridge::error_json(bridge::INTERNAL_ERROR);
            match catch_unwind(AssertUnwindSafe(|| jni_json(&env, &json))) {
                Ok(pointer) => pointer,
                Err(_) => std::ptr::null_mut(),
            }
        }
    }
}

/// `com.kpwallet.signer.core.NativeCore.selfTest(): String`
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_selfTest<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_jstring(env, |_env| Ok(bridge::self_test()))
}

/// `com.kpwallet.signer.core.NativeCore.generateMnemonic(): String`
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_generateMnemonic<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    guarded_jstring(env, |_env| Ok(bridge::generate_mnemonic()))
}

/// `com.kpwallet.signer.core.NativeCore.validateMnemonic(phrase: String): Boolean`
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_validateMnemonic<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    phrase: JString<'local>,
) -> jboolean {
    let valid = catch_unwind(AssertUnwindSafe(|| {
        match read_java_string(&mut env, &phrase) {
            Some(phrase) => bridge::validate_mnemonic(phrase.as_str()),
            None => false,
        }
    }));
    match valid {
        Ok(true) => 1,
        _ => 0,
    }
}

/// `com.kpwallet.signer.core.NativeCore.deriveAccount(mnemonic: String, passphrase: String, index: Int): String`
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_deriveAccount<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    mnemonic: JString<'local>,
    passphrase: JString<'local>,
    index: jint,
) -> jstring {
    guarded_jstring(env, |env| {
        let mnemonic = read_java_string(env, &mnemonic).ok_or(bridge::BAD_INPUT)?;
        let passphrase = read_java_string(env, &passphrase).ok_or(bridge::BAD_INPUT)?;
        Ok(bridge::derive_account(
            mnemonic.as_str(),
            passphrase.as_str(),
            i64::from(index),
        ))
    })
}

/// `com.kpwallet.signer.core.NativeCore.sealWallet(walletId, mnemonic, passphrase, pin, kTeeHex, wrappedKteeB64, securityLevel, label, createdAt): String`
#[allow(unsafe_code)]
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_sealWallet<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    wallet_id: JString<'local>,
    mnemonic: JString<'local>,
    passphrase: JString<'local>,
    pin: JString<'local>,
    k_tee_hex: JString<'local>,
    wrapped_ktee_b64: JString<'local>,
    security_level: JString<'local>,
    label: JString<'local>,
    created_at: jlong,
) -> jstring {
    guarded_jstring(env, |env| {
        let wallet_id = read_java_string(env, &wallet_id).ok_or(bridge::BAD_INPUT)?;
        let mnemonic = read_java_string(env, &mnemonic).ok_or(bridge::BAD_INPUT)?;
        let passphrase = read_java_string(env, &passphrase).ok_or(bridge::BAD_INPUT)?;
        let pin = read_java_string(env, &pin).ok_or(bridge::BAD_INPUT)?;
        let k_tee_hex = read_java_string(env, &k_tee_hex).ok_or(bridge::BAD_INPUT)?;
        let wrapped_ktee_b64 = read_java_string(env, &wrapped_ktee_b64).ok_or(bridge::BAD_INPUT)?;
        let security_level = read_java_string(env, &security_level).ok_or(bridge::BAD_INPUT)?;
        let label = read_java_string(env, &label).ok_or(bridge::BAD_INPUT)?;
        Ok(bridge::seal_wallet(
            wallet_id.as_str(),
            mnemonic.as_str(),
            passphrase.as_str(),
            pin.as_str(),
            k_tee_hex.as_str(),
            wrapped_ktee_b64.as_str(),
            security_level.as_str(),
            label.as_str(),
            created_at,
        ))
    })
}

/// `com.kpwallet.signer.core.NativeCore.unlockWallet(envelopeJson: String, pin: String, kTeeHex: String, index: Int): String`
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_kpwallet_signer_core_NativeCore_unlockWallet<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    envelope_json: JString<'local>,
    pin: JString<'local>,
    k_tee_hex: JString<'local>,
    index: jint,
) -> jstring {
    guarded_jstring(env, |env| {
        let envelope_json = read_java_string(env, &envelope_json).ok_or(bridge::BAD_INPUT)?;
        let pin = read_java_string(env, &pin).ok_or(bridge::BAD_INPUT)?;
        let k_tee_hex = read_java_string(env, &k_tee_hex).ok_or(bridge::BAD_INPUT)?;
        Ok(bridge::unlock_wallet(
            envelope_json.as_str(),
            pin.as_str(),
            k_tee_hex.as_str(),
            i64::from(index),
        ))
    })
}
