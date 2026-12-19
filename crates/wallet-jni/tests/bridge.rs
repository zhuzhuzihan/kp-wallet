use serde_json::{json, Value};
use wallet_chain::bip32::derive_eth_account;
use wallet_chain::mnemonic::mnemonic_to_seed_24;
use wallet_core::{
    AeadAlg, Argon2Params, Envelope, Factors, KdfConfig, Meta, Mode, SecurityLevel, SeedPayload,
    TeeFactor,
};
use wallet_jni::bridge;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const PIN: &str = "correct-pin-123";

fn parse(json: &str) -> Value {
    serde_json::from_str(json).expect("bridge output is valid JSON")
}

fn error_code(json: &str) -> String {
    let value = parse(json);
    assert_eq!(value["ok"], false);
    value["error"]
        .as_str()
        .expect("error code is a string")
        .to_owned()
}

fn build_low_cost_envelope(
    pin: &str,
    k_tee: &[u8; 32],
    index: u32,
    meta_address_override: Option<&str>,
    meta_path_override: Option<&str>,
) -> String {
    let params = Argon2Params::new(8_192, 1, 1).expect("valid test Argon2 params");
    let seed = mnemonic_to_seed_24(PHRASE, "TREZOR").expect("valid test mnemonic");
    let account = derive_eth_account(&seed[..], index).expect("valid test index");
    let meta = Meta {
        address: meta_address_override
            .map(str::to_owned)
            .unwrap_or_else(|| format!("0x{}", hex::encode(account.address))),
        path: meta_path_override
            .map(str::to_owned)
            .unwrap_or(account.path),
        created_at: 1_700_000_000,
        label: Some("Test".to_owned()),
    };
    let kdf =
        KdfConfig::new(Mode::TeePin, params, &[0x01u8; 16], &[0x02u8; 16]).expect("valid KDF");
    let factors = Factors {
        tee: Some(TeeFactor {
            key_alias: "kp-wallet-tee-v1".to_owned(),
            security_level: SecurityLevel::Tee,
            wrapped_ktee: Some("dGVzdA==".to_owned()),
        }),
        yubikey: None,
    };
    let payload = SeedPayload::new(&seed[..], None).expect("valid seed payload");
    let mut envelope = Envelope::new(
        "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e",
        Mode::TeePin,
        kdf,
        factors,
        meta,
        AeadAlg::Aes256Gcm,
    )
    .expect("valid envelope");
    envelope
        .seal_seed_with_pin_and_nonce(pin, Some(k_tee), None, &[0x09u8; 12], &payload)
        .expect("seal succeeds");
    envelope.to_json_string().expect("envelope JSON")
}

#[test]
fn self_test_runs_all_vectors() {
    let value = parse(&bridge::self_test());
    assert_eq!(value["ok"], true);
    assert_eq!(value["count"], 4);
    assert_eq!(
        value["tests"],
        json!(["bip39", "bip32", "eip155", "envelope"])
    );
}

#[test]
fn generate_and_validate_mnemonic() {
    let first = parse(&bridge::generate_mnemonic());
    assert_eq!(first["ok"], true);
    assert_eq!(first["words"], 24);
    let phrase = first["mnemonic"].as_str().expect("mnemonic string");
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert!(bridge::validate_mnemonic(phrase));

    let second = parse(&bridge::generate_mnemonic());
    assert_eq!(second["ok"], true);
    assert_ne!(phrase, second["mnemonic"].as_str().unwrap());
}

#[test]
fn validate_mnemonic_rejects_invalid_phrases() {
    assert!(bridge::validate_mnemonic(PHRASE));
    assert!(!bridge::validate_mnemonic(
        "test test test test test test test test test test test junk"
    ));
    let bad_checksum = PHRASE.replacen(" art", " abandon", 1);
    assert!(!bridge::validate_mnemonic(&bad_checksum));
    assert!(!bridge::validate_mnemonic(""));
    assert!(!bridge::validate_mnemonic("not a mnemonic"));
}

#[test]
fn derive_account_matches_wallet_chain() {
    let seed = mnemonic_to_seed_24(PHRASE, "TREZOR").expect("valid test seed");
    for index in [0u32, 1, 42, 0x7fff_ffff] {
        let expected = derive_eth_account(&seed[..], index).expect("valid derivation");
        let value = parse(&bridge::derive_account(PHRASE, "TREZOR", i64::from(index)));
        assert_eq!(value["ok"], true);
        assert_eq!(value["index"], json!(index));
        assert_eq!(value["path"], expected.path);
        assert_eq!(
            value["address"],
            format!("0x{}", hex::encode(expected.address))
        );
        assert_eq!(value["addressEip55"], expected.address_eip55);

        let address = value["address"].as_str().unwrap();
        assert_eq!(address.len(), 42);
        assert!(address.starts_with("0x"));
        assert!(address[2..]
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    }
}

#[test]
fn derive_account_rejects_bad_inputs() {
    for index in [-1i64, 0x8000_0000, 0xffff_ffff] {
        assert_eq!(
            error_code(&bridge::derive_account(PHRASE, "", index)),
            "BAD_INPUT"
        );
    }
    assert_eq!(
        error_code(&bridge::derive_account("not a valid mnemonic", "", 0)),
        "BAD_INPUT"
    );
    assert_eq!(
        error_code(&bridge::derive_account(
            "test test test test test test test test test test test junk",
            "",
            0
        )),
        "BAD_INPUT"
    );
}

#[test]
fn seal_and_unlock_roundtrip() {
    let k_tee = [0x42u8; 32];
    let k_tee_hex = hex::encode(k_tee);
    let wrapped = "d3JhcHBlZC1rdGVl";
    let created_at = 1_700_000_000i64;

    let sealed = parse(&bridge::seal_wallet(
        "ignored-wallet-id",
        PHRASE,
        "TREZOR",
        PIN,
        &k_tee_hex,
        wrapped,
        "strongbox",
        "Treasury",
        created_at,
    ));
    assert_eq!(sealed["ok"], true);
    let envelope_json = sealed["envelope"].as_str().expect("envelope JSON string");
    let envelope = parse(envelope_json);

    let seed = mnemonic_to_seed_24(PHRASE, "TREZOR").expect("valid test seed");
    let expected = derive_eth_account(&seed[..], 0).expect("valid test derivation");
    let expected_address = format!("0x{}", hex::encode(expected.address));

    assert_eq!(envelope["v"], 1);
    assert_eq!(envelope["mode"], "tee+pin");
    let wallet_id = envelope["walletId"].as_str().expect("wallet id");
    assert_eq!(wallet_id.len(), 32);
    assert!(wallet_id
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(wallet_id, "ignored-wallet-id");

    assert_eq!(envelope["kdf"]["argon2id"]["m"], 131_072);
    assert_eq!(envelope["kdf"]["argon2id"]["t"], 3);
    assert_eq!(envelope["kdf"]["argon2id"]["p"], 1);
    assert_eq!(envelope["kdf"]["hkdf"]["info"], "kp-wallet/kek/a/v1");
    assert_eq!(envelope["factors"]["tee"]["keyAlias"], "kp-wallet-tee-v1");
    assert_eq!(envelope["factors"]["tee"]["securityLevel"], "strongbox");
    assert_eq!(envelope["factors"]["tee"]["wrappedKtee"], wrapped);
    assert!(envelope["factors"].get("yubikey").is_none());

    assert_eq!(envelope["meta"]["address"], expected_address);
    assert_eq!(envelope["meta"]["path"], "m/44'/60'/0'/0/0");
    assert_eq!(envelope["meta"]["createdAt"], json!(created_at));
    assert_eq!(envelope["meta"]["label"], "Treasury");
    assert_eq!(envelope["aead"]["alg"], "aes-256-gcm");

    let parsed_envelope = Envelope::from_json_str(envelope_json).expect("valid envelope");
    assert_eq!(parsed_envelope.meta.address, expected_address);

    let unlocked = parse(&bridge::unlock_wallet(envelope_json, PIN, &k_tee_hex, 0));
    assert_eq!(unlocked["ok"], true);
    assert_eq!(unlocked["index"], 0);
    assert_eq!(unlocked["address"], expected_address);
    assert_eq!(unlocked["addressEip55"], expected.address_eip55);
    assert_eq!(unlocked["path"], expected.path);
}

#[test]
fn seal_wallet_validates_inputs() {
    let k_tee_hex = hex::encode([0x42u8; 32]);
    let short_k_tee_hex = "1".repeat(62);

    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id", PHRASE, "", "1234567", &k_tee_hex, "d3JhcA==", "tee", "label", 0
        )),
        "INVALID_PIN"
    );
    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id", PHRASE, "", "12345678", "zz", "d3JhcA==", "tee", "label", 0
        )),
        "BAD_INPUT"
    );
    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id",
            PHRASE,
            "",
            "12345678",
            &short_k_tee_hex,
            "d3JhcA==",
            "tee",
            "label",
            0
        )),
        "BAD_INPUT"
    );
    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id", PHRASE, "", "12345678", &k_tee_hex, "", "tee", "label", 0
        )),
        "BAD_INPUT"
    );
    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id",
            "bad mnemonic",
            "",
            "12345678",
            &k_tee_hex,
            "d3JhcA==",
            "tee",
            "label",
            0
        )),
        "BAD_INPUT"
    );
    assert_eq!(
        error_code(&bridge::seal_wallet(
            "id", PHRASE, "", "12345678", &k_tee_hex, "d3JhcA==", "tee", "label", -1
        )),
        "BAD_INPUT"
    );
}

#[test]
fn unlock_wallet_reports_errors_and_mismatches() {
    let k_tee = [0x42u8; 32];
    let k_tee_hex = hex::encode(k_tee);
    let valid = build_low_cost_envelope(PIN, &k_tee, 0, None, None);

    let baseline = parse(&bridge::unlock_wallet(&valid, PIN, &k_tee_hex, 0));
    assert_eq!(baseline["ok"], true);
    assert_eq!(baseline["index"], 0);

    for bad in ["", "{", "{}", "null", r#"{"v":1}"#] {
        assert_eq!(
            error_code(&bridge::unlock_wallet(bad, PIN, &k_tee_hex, 0)),
            "INVALID_ENVELOPE"
        );
    }

    let short_k_tee_hex = "1".repeat(62);
    let long_k_tee_hex = "1".repeat(66);
    for bad in ["", "zz", short_k_tee_hex.as_str(), long_k_tee_hex.as_str()] {
        assert_eq!(
            error_code(&bridge::unlock_wallet(&valid, PIN, bad, 0)),
            "BAD_INPUT"
        );
    }

    for index in [-1i64, 0x8000_0000] {
        assert_eq!(
            error_code(&bridge::unlock_wallet(&valid, PIN, &k_tee_hex, index)),
            "BAD_INPUT"
        );
    }

    assert_eq!(
        error_code(&bridge::unlock_wallet(&valid, "short", &k_tee_hex, 0)),
        "INVALID_PIN"
    );
    assert_eq!(
        error_code(&bridge::unlock_wallet(
            &valid,
            "wrong-pin-123",
            &k_tee_hex,
            0
        )),
        "AEAD_FAILED"
    );
    let wrong_k_tee_hex = hex::encode([0x43u8; 32]);
    assert_eq!(
        error_code(&bridge::unlock_wallet(&valid, PIN, &wrong_k_tee_hex, 0)),
        "AEAD_FAILED"
    );

    let mut tampered = parse(&valid);
    let ciphertext = tampered["aead"]["ciphertext"]
        .as_str()
        .expect("ciphertext")
        .to_owned();
    let mut chars: Vec<char> = ciphertext.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    tampered["aead"]["ciphertext"] = Value::String(chars.into_iter().collect());
    let tampered_json = serde_json::to_string(&tampered).expect("tampered envelope JSON");
    assert_eq!(
        error_code(&bridge::unlock_wallet(&tampered_json, PIN, &k_tee_hex, 0)),
        "AEAD_FAILED"
    );

    let wrong_address = build_low_cost_envelope(
        PIN,
        &k_tee,
        0,
        Some("0x000000000000000000000000000000000000dead"),
        None,
    );
    assert_eq!(
        error_code(&bridge::unlock_wallet(&wrong_address, PIN, &k_tee_hex, 0)),
        "ACCOUNT_MISMATCH"
    );

    let wrong_path = build_low_cost_envelope(PIN, &k_tee, 0, None, Some("m/44'/60'/0'/0/1"));
    assert_eq!(
        error_code(&bridge::unlock_wallet(&wrong_path, PIN, &k_tee_hex, 0)),
        "ACCOUNT_MISMATCH"
    );

    assert_eq!(
        error_code(&bridge::unlock_wallet(&valid, PIN, &k_tee_hex, 1)),
        "ACCOUNT_MISMATCH"
    );
}
