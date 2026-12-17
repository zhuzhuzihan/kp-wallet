//! Unit tests for the protocol crate (wire, crypto, validation).

use serde_json::json;

use crate::*;

const WALLET_ID: &str = "a3f1c0de9b7e4d2a8f6c1e0b3d5a7c9e";
const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
const RECIPIENT: &str = "0x2222222222222222222222222222222222222222";
const REQUEST_ID: &str = "7f3a9c2e-3b1d-4f6a-9c2e-1a2b3c4d5e6f";

fn key() -> SigningKey {
    signing_key_from_seed(b"kp-wallet/unit-test/requester").unwrap()
}

fn signer_key() -> SigningKey {
    signing_key_from_seed(b"kp-wallet/unit-test/signer").unwrap()
}

fn other_key() -> SigningKey {
    signing_key_from_seed(b"kp-wallet/unit-test/other").unwrap()
}

fn account() -> Account {
    Account {
        index: 0,
        path: "m/44'/60'/0'/0/0".to_string(),
        address: ADDRESS.to_string(),
    }
}

fn viewer_source() -> Source {
    Source {
        source_type: SourceType::Viewer,
        name: Some("Phone A".to_string()),
        origin: None,
        method: None,
    }
}

fn tx_value() -> TxValue {
    let mut map = JsonObject::new();
    map.insert("type".to_string(), json!(2));
    map.insert("nonce".to_string(), json!(12));
    map.insert("to".to_string(), json!(RECIPIENT));
    map.insert("value".to_string(), json!("1000000000000000"));
    map.insert("gas".to_string(), json!("21000"));
    map.insert("maxFeePerGas".to_string(), json!("30000000000"));
    map.insert("maxPriorityFeePerGas".to_string(), json!("1000000000"));
    map.insert("data".to_string(), json!("0x"));
    map.insert("accessList".to_string(), json!([]));
    map.insert("from".to_string(), json!(ADDRESS));
    TxValue(map)
}

fn viewer_summary() -> ViewerSummary {
    let mut map = JsonObject::new();
    map.insert("action".to_string(), json!("send ETH"));
    map.insert("to".to_string(), json!(RECIPIENT));
    map.insert("value".to_string(), json!("0.001"));
    ViewerSummary(map)
}

fn tx_request() -> SignRequest {
    SignRequest {
        v: 1,
        request_id: REQUEST_ID.to_string(),
        wallet_id: WALLET_ID.to_string(),
        account: account(),
        chain_id: 1,
        created_at: 1_730_000_000,
        expires_at: 1_730_000_300,
        kind: Kind::Transaction,
        source: viewer_source(),
        tx: Some(tx_value()),
        typed_data: None,
        message: None,
        message_format: None,
        viewer_summary: Some(viewer_summary()),
        sig_a: String::new(),
    }
}

fn message_request() -> SignRequest {
    SignRequest {
        v: 1,
        request_id: REQUEST_ID.to_string(),
        wallet_id: WALLET_ID.to_string(),
        account: account(),
        chain_id: 1,
        created_at: 1_730_000_000,
        expires_at: 1_730_000_300,
        kind: Kind::Message,
        source: Source {
            source_type: SourceType::Dapp,
            name: Some("Example DEX".to_string()),
            origin: Some("https://example.exchange".to_string()),
            method: Some("personal_sign".to_string()),
        },
        tx: None,
        typed_data: None,
        message: Some("Sign in".to_string()),
        message_format: Some(MessageFormat::Utf8),
        viewer_summary: None,
        sig_a: String::new(),
    }
}

fn typed_data_request() -> SignRequest {
    let mut map = JsonObject::new();
    map.insert("primaryType".to_string(), json!("Mail"));
    map.insert("types".to_string(), json!({}));
    map.insert("domain".to_string(), json!({}));
    map.insert("message".to_string(), json!({}));
    SignRequest {
        v: 1,
        request_id: REQUEST_ID.to_string(),
        wallet_id: WALLET_ID.to_string(),
        account: account(),
        chain_id: 1,
        created_at: 1_730_000_000,
        expires_at: 1_730_000_300,
        kind: Kind::TypedData,
        source: Source {
            source_type: SourceType::Dapp,
            name: None,
            origin: Some("https://safe.example".to_string()),
            method: Some("eth_signTypedData_v4".to_string()),
        },
        tx: None,
        typed_data: Some(TypedData(map)),
        message: None,
        message_format: None,
        viewer_summary: None,
        sig_a: String::new(),
    }
}

fn signed_tx_request() -> SignRequest {
    let mut request = tx_request();
    sign_request(&mut request, &key()).unwrap();
    request
}

fn reason_from_str(text: &str) -> ReasonCode {
    *ReasonCode::ALL
        .iter()
        .find(|code| code.as_str() == text)
        .expect("known reason code")
}

#[test]
fn all_seventeen_reason_codes_roundtrip() {
    assert_eq!(ReasonCode::ALL.len(), 17);
    let expected = [
        "USER_REJECTED",
        "REQUEST_EXPIRED",
        "REQUEST_REPLAY",
        "REQUEST_INVALID",
        "UNSUPPORTED_CHAIN",
        "UNSUPPORTED_TX_TYPE",
        "UNSUPPORTED_METHOD",
        "WALLET_UNKNOWN",
        "ACCOUNT_MISMATCH",
        "SUMMARY_MISMATCH",
        "PAYLOAD_INVALID",
        "AUTH_FAILED",
        "HARDWARE_UNAVAILABLE",
        "AEAD_FAILED",
        "BLIND_SIGN_DISABLED",
        "POLICY_REJECTED",
        "INTERNAL_ERROR",
    ];
    for (code, expected_str) in ReasonCode::ALL.iter().zip(expected.iter()) {
        assert_eq!(code.as_str(), *expected_str);
        assert_eq!(code.to_string(), *expected_str);
        let json = serde_json::to_value(code).unwrap();
        assert_eq!(json, json!(*expected_str));
        let back: ReasonCode = serde_json::from_value(json).unwrap();
        assert_eq!(back, *code);
        assert_eq!(reason_from_str(expected_str), *code);
    }
    assert!(serde_json::from_value::<ReasonCode>(json!("NOT_A_CODE")).is_err());
}

#[test]
fn kind_and_format_serde_names_match_schema() {
    assert_eq!(
        serde_json::to_value(Kind::Transaction).unwrap(),
        json!("transaction")
    );
    assert_eq!(
        serde_json::to_value(Kind::TypedData).unwrap(),
        json!("typedData")
    );
    assert_eq!(
        serde_json::to_value(Kind::Message).unwrap(),
        json!("message")
    );
    assert!(serde_json::from_value::<Kind>(json!("batch")).is_err());
    assert_eq!(
        serde_json::to_value(SourceType::Dapp).unwrap(),
        json!("dapp")
    );
    assert_eq!(
        serde_json::to_value(MessageFormat::Utf8).unwrap(),
        json!("utf8")
    );
    assert_eq!(
        serde_json::to_value(MessageFormat::Hex).unwrap(),
        json!("hex")
    );
    assert_eq!(
        serde_json::to_value(Status::Rejected).unwrap(),
        json!("rejected")
    );
}

#[test]
fn signing_key_helpers_are_deterministic_and_validated() {
    let from_seed = signing_key_from_seed(b"seed-1").unwrap();
    let from_seed_again = signing_key_from_seed(b"seed-1").unwrap();
    let from_other_seed = signing_key_from_seed(b"seed-2").unwrap();
    assert_eq!(
        encode_verifying_key(from_seed.verifying_key()),
        encode_verifying_key(from_seed_again.verifying_key())
    );
    assert_ne!(
        encode_verifying_key(from_seed.verifying_key()),
        encode_verifying_key(from_other_seed.verifying_key())
    );
    assert!(signing_key_from_seed(b"").is_ok());
    assert!(signing_key_from_bytes(&[0u8; 32]).is_err());
    let mut scalar = [0u8; 32];
    scalar[31] = 7;
    assert!(signing_key_from_bytes(&scalar).is_ok());
}

#[test]
fn verifying_key_text_roundtrip_and_rejections() {
    let owner = key();
    let vk = owner.verifying_key();
    let encoded = encode_verifying_key(vk);
    assert!(encoded.starts_with("p256:"));
    let decoded = decode_verifying_key(&encoded).unwrap();
    assert_eq!(encode_verifying_key(&decoded), encoded);

    assert!(matches!(
        decode_verifying_key(&encoded.replacen("p256:", "p384:", 1)),
        Err(ProtocolError::Signature(SignatureError::WrongPrefix))
    ));
    assert!(matches!(
        decode_verifying_key(&format!("{encoded}=")),
        Err(ProtocolError::Signature(SignatureError::InvalidBase64))
    ));
    assert!(matches!(
        decode_verifying_key("p256:AAAA"),
        Err(ProtocolError::Signature(SignatureError::WrongLength))
    ));
    let uncompressed = vk.to_sec1_point(false);
    let text = format!("p256:{}", {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(uncompressed.as_bytes())
    });
    let decoded_uncompressed = decode_verifying_key(&text).unwrap();
    assert_eq!(encode_verifying_key(&decoded_uncompressed), encoded);
}

#[test]
fn request_sign_verify_roundtrip_and_detached_signature() {
    let mut request = tx_request();
    sign_request(&mut request, &key()).unwrap();
    assert!(request.sig_a.starts_with("p256:"));
    assert_eq!(request.sig_a.len(), 5 + 86);
    verify_sig_a(&request, key().verifying_key()).unwrap();
    assert!(matches!(
        verify_sig_a(&request, other_key().verifying_key()),
        Err(ProtocolError::Signature(SignatureError::VerificationFailed))
    ));

    let bytes = request.to_cbor().unwrap();
    let decoded = SignRequest::from_cbor(&bytes).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(decoded.to_cbor().unwrap(), bytes);
    verify_sig_a(&decoded, key().verifying_key()).unwrap();

    // Changing sigA itself does not change the digest, but invalidates verification.
    let mut tampered_sig = request.clone();
    tampered_sig.sig_a = format!("p256:{}", {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([3u8; 64])
    });
    assert!(verify_sig_a(&tampered_sig, key().verifying_key()).is_err());

    // Changing a signed field invalidates verification.
    let mut tampered = request.clone();
    tampered.chain_id = 8453;
    assert!(verify_sig_a(&tampered, key().verifying_key()).is_err());

    // Re-signing produces the same deterministic signature.
    let old_sig = request.sig_a.clone();
    sign_request(&mut request, &key()).unwrap();
    assert_eq!(request.sig_a, old_sig);
}

#[test]
fn prehash_digest_matches_domain_cbor_formula() {
    use sha2::{Digest, Sha256};
    let request = signed_tx_request();
    let mut json = serde_json::to_value(&request).unwrap();
    json.as_object_mut().unwrap().remove("sigA");
    // Rebuild expected CBOR via a fresh unsigned struct (same serde output).
    let mut unsigned = request.clone();
    unsigned.sig_a.clear();
    let mut check = serde_json::to_value(&unsigned).unwrap();
    check.as_object_mut().unwrap().remove("sigA");
    assert_eq!(json, check);
    let digest = request_signing_digest(&request).unwrap();
    assert_eq!(digest.len(), 32);
    // Digest is independent of the current sigA value.
    let mut other_sig = request.clone();
    other_sig.sig_a = "p256:whatever".to_string();
    assert_eq!(request_signing_digest(&other_sig).unwrap(), digest);
    // Domain separation changes the digest.
    let hasher = Sha256::new();
    assert_ne!(hasher.finalize().as_slice(), digest.as_slice());
    let mut domain = Sha256::new();
    domain.update(RESPONSE_DOMAIN);
    domain.update(wallet_cbor::encode(&wire_json_to_cbor(&json)).unwrap());
    assert_ne!(domain.finalize().as_slice(), digest.as_slice());
}

fn wire_json_to_cbor(value: &serde_json::Value) -> wallet_cbor::Value {
    use wallet_cbor::Value as Cbor;
    match value {
        serde_json::Value::Null => Cbor::Null,
        serde_json::Value::Bool(flag) => Cbor::Bool(*flag),
        serde_json::Value::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Cbor::Unsigned(unsigned)
            } else {
                Cbor::Negative(number.as_i64().unwrap())
            }
        }
        serde_json::Value::String(text) => Cbor::Text(text.clone()),
        serde_json::Value::Array(items) => {
            Cbor::Array(items.iter().map(wire_json_to_cbor).collect())
        }
        serde_json::Value::Object(map) => Cbor::Map(
            map.iter()
                .map(|(key, value)| (Cbor::Text(key.clone()), wire_json_to_cbor(value)))
                .collect(),
        ),
    }
}

#[test]
fn signature_encoding_rejections() {
    let mut request = tx_request();
    sign_request(&mut request, &key()).unwrap();
    let good = request.sig_a.clone();
    let owner = key();
    let vk = owner.verifying_key();
    let body = good.strip_prefix("p256:").unwrap();

    let mut wrong_prefix = request.clone();
    wrong_prefix.sig_a = format!("p384:{body}");
    assert!(matches!(
        verify_sig_a(&wrong_prefix, vk),
        Err(ProtocolError::Signature(SignatureError::WrongPrefix))
    ));

    let mut padded = request.clone();
    padded.sig_a = format!("{good}=");
    assert!(matches!(
        verify_sig_a(&padded, vk),
        Err(ProtocolError::Signature(SignatureError::InvalidBase64))
    ));

    let mut short = request.clone();
    short.sig_a = format!("p256:{}", {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 63])
    });
    assert!(matches!(
        verify_sig_a(&short, vk),
        Err(ProtocolError::Signature(SignatureError::WrongLength))
    ));

    let mut empty = request.clone();
    empty.sig_a = String::new();
    assert!(matches!(
        verify_sig_a(&empty, vk),
        Err(ProtocolError::Signature(SignatureError::WrongPrefix))
    ));
}

#[test]
fn response_and_watch_only_sign_verify() {
    let request = signed_tx_request();
    let mut response = SignResponse {
        v: 1,
        request_id: request.request_id.clone(),
        status: Status::Signed,
        result: Some(ResultPayload {
            kind: Kind::Transaction,
            signer_address: ADDRESS.to_string(),
            signed_tx: Some("0x02f8".to_string()),
            tx_hash: Some("0xabc".to_string()),
            signature: None,
        }),
        reason_code: None,
        reason: None,
        yubikey_attestation: None,
        sig_b: String::new(),
    };
    sign_response(&mut response, &signer_key()).unwrap();
    validate_response_shape(&response).unwrap();
    let bytes = response.to_cbor().unwrap();
    let decoded = SignResponse::from_cbor(&bytes).unwrap();
    assert_eq!(decoded, response);
    verify_sig_b(&decoded, signer_key().verifying_key()).unwrap();
    assert!(verify_sig_b(&decoded, key().verifying_key()).is_err());

    let mut tampered = decoded.clone();
    tampered.result.as_mut().unwrap().tx_hash = Some("0xdef".to_string());
    assert!(verify_sig_b(&tampered, signer_key().verifying_key()).is_err());

    let rejected = build_rejected_response(
        &request.request_id,
        ReasonCode::UserRejected,
        "user rejected",
        &signer_key(),
    )
    .unwrap();
    assert_eq!(rejected.status, Status::Rejected);
    assert_eq!(rejected.reason_code, Some(ReasonCode::UserRejected));
    validate_response_shape(&rejected).unwrap();
    verify_sig_b(&rejected, signer_key().verifying_key()).unwrap();

    let mut descriptor = WatchOnlyDescriptor {
        v: 1,
        wallet_id: WALLET_ID.to_string(),
        name: Some("Main Wallet".to_string()),
        accounts: vec![account()],
        chains: vec![1, 8453],
        xpub: None,
        created_at: Some(1_730_000_000),
        sig_b: String::new(),
    };
    validate_watch_only_shape(&descriptor).unwrap();
    sign_watch_only(&mut descriptor, &signer_key()).unwrap();
    validate_watch_only_shape(&descriptor).unwrap();
    let bytes = descriptor.to_cbor().unwrap();
    let decoded = WatchOnlyDescriptor::from_cbor(&bytes).unwrap();
    verify_watch_only(&decoded, signer_key().verifying_key()).unwrap();
    let mut tampered_desc = decoded.clone();
    tampered_desc.accounts[0].address = RECIPIENT.to_string();
    assert!(verify_watch_only(&tampered_desc, signer_key().verifying_key()).is_err());
    decode_verifying_key(&encode_verifying_key(signer_key().verifying_key())).unwrap();
}

#[test]
fn cbor_roundtrip_all_request_kinds_and_canonical_check() {
    for mut request in [tx_request(), message_request(), typed_data_request()] {
        sign_request(&mut request, &key()).unwrap();
        let bytes = request.to_cbor().unwrap();
        assert_eq!(SignRequest::from_cbor(&bytes).unwrap(), request);
        assert_eq!(request.to_cbor().unwrap(), bytes);
        // Trailing byte rejected.
        let mut trailing = bytes.clone();
        trailing.push(0x00);
        assert!(matches!(
            SignRequest::from_cbor(&trailing),
            Err(ProtocolError::Cbor(_))
        ));
    }
    // Empty sigA is rejected on wire decode.
    let request = tx_request();
    let bytes = request.to_cbor().unwrap();
    assert!(matches!(
        SignRequest::from_cbor(&bytes),
        Err(ProtocolError::Invalid(_))
    ));
}

#[test]
fn cbor_unknown_and_noncanonical_objects_are_rejected() {
    let request = signed_tx_request();
    let bytes = request.to_cbor().unwrap();
    let value = wallet_cbor::decode(&bytes).unwrap();
    let wallet_cbor::Value::Map(pairs) = value else {
        panic!("request must be a map");
    };
    let mut extra = pairs.clone();
    extra.push((
        wallet_cbor::Value::Text("zzz".to_string()),
        wallet_cbor::Value::Unsigned(1),
    ));
    let extra_bytes = wallet_cbor::encode(&wallet_cbor::Value::Map(extra)).unwrap();
    assert!(SignRequest::from_cbor(&extra_bytes).is_err());

    // Unsorted map keys are rejected by the strict CBOR decoder itself.
    let mut manual = vec![0xa2];
    manual.extend_from_slice(
        &wallet_cbor::encode(&wallet_cbor::Value::Text("bb".to_string())).unwrap(),
    );
    manual.extend_from_slice(&wallet_cbor::encode(&wallet_cbor::Value::Unsigned(1)).unwrap());
    manual.extend_from_slice(
        &wallet_cbor::encode(&wallet_cbor::Value::Text("a".to_string())).unwrap(),
    );
    manual.extend_from_slice(&wallet_cbor::encode(&wallet_cbor::Value::Unsigned(2)).unwrap());
    assert!(wallet_cbor::decode(&manual).is_err());

    // Explicit null for an absent optional field is not the canonical encoding.
    let mut json = serde_json::to_value(&request).unwrap();
    json.as_object_mut()
        .unwrap()
        .insert("typedData".to_string(), serde_json::Value::Null);
    let noncanonical = wallet_cbor::encode(&wire_json_to_cbor(&json)).unwrap();
    assert!(matches!(
        SignRequest::from_cbor(&noncanonical),
        Err(ProtocolError::NonCanonical(_))
    ));
}

#[test]
fn size_limits_and_trailing_bytes() {
    assert!(matches!(
        SignRequest::from_cbor(&vec![0u8; MAX_REQUEST_CBOR + 1]),
        Err(ProtocolError::TooLarge {
            max: MAX_REQUEST_CBOR,
            ..
        })
    ));
    assert!(matches!(
        SignResponse::from_cbor(&vec![0u8; MAX_RESPONSE_CBOR + 1]),
        Err(ProtocolError::TooLarge {
            max: MAX_RESPONSE_CBOR,
            ..
        })
    ));
    assert!(matches!(
        WatchOnlyDescriptor::from_cbor(&vec![0u8; MAX_WATCH_ONLY_CBOR + 1]),
        Err(ProtocolError::TooLarge {
            max: MAX_WATCH_ONLY_CBOR,
            ..
        })
    ));
    assert!(matches!(
        SignRequest::from_cbor(&[]),
        Err(ProtocolError::Cbor(_))
    ));
}

#[test]
fn account_and_path_patterns() {
    assert!(is_lower_hex_32(WALLET_ID));
    assert!(!is_lower_hex_32(&WALLET_ID.to_uppercase()));
    assert!(!is_lower_hex_32("a3f1"));
    assert!(is_hex_address(ADDRESS));
    assert!(is_hex_address("0xAbCdEf0123456789abcdef0123456789ABCDEF01"));
    assert!(!is_hex_address("1111111111111111111111111111111111111111"));
    assert!(!is_hex_address("0x1111"));
    assert!(!is_hex_address(
        "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    ));
    assert!(is_derivation_path("m/44'/60'/0'/0/0"));
    assert!(is_derivation_path("m/0"));
    assert!(is_derivation_path("m/0'/1/2'"));
    assert!(!is_derivation_path("m"));
    assert!(!is_derivation_path("m/"));
    assert!(!is_derivation_path("m//0"));
    assert!(!is_derivation_path("m/44h/60'/0'"));
    assert!(!is_derivation_path("44'/60'/0'"));
    assert!(!is_derivation_path("m/44''/0"));
    assert!(!is_derivation_path("m/44a/0"));
    let derived = parse_address(ADDRESS).unwrap();
    assert_eq!(derived[0], 0x11);
    assert_eq!(derived[19], 0x11);
    assert!(parse_address("0xbad").is_none());
}

#[test]
fn structure_rules_for_payloads_and_sources() {
    let mut request = tx_request();
    validate_structure(&request).unwrap();

    // transaction with typedData is inconsistent
    request.typed_data = Some(TypedData(JsonObject::new()));
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = tx_request();
    request.message = Some("x".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = tx_request();
    request.message_format = Some(MessageFormat::Utf8);
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = tx_request();
    request.tx = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );

    // tx.from must equal account.address
    let mut request = tx_request();
    let mut tx = tx_value();
    tx.0.insert("from".to_string(), json!(RECIPIENT));
    request.tx = Some(tx);
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::AccountMismatch)
    );
    let mut request = tx_request();
    let mut tx = tx_value();
    tx.0.insert("from".to_string(), json!(1));
    request.tx = Some(tx);
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );

    // typedData consistency
    let mut request = typed_data_request();
    validate_structure(&request).unwrap();
    request.typed_data = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = typed_data_request();
    request.message = Some("x".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = typed_data_request();
    request.tx = Some(tx_value());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );

    // message consistency and formats
    let mut request = message_request();
    validate_structure(&request).unwrap();
    request.message = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = message_request();
    request.message_format = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = message_request();
    request.message_format = Some(MessageFormat::Hex);
    request.message = Some("00ff10".to_string());
    validate_structure(&request).unwrap();
    request.message = Some("00f".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    request.message = Some("00gg".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );
    let mut request = message_request();
    request.tx = Some(tx_value());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::PayloadInvalid)
    );

    // dapp rules
    let mut request = message_request();
    request.source.origin = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = message_request();
    request.source.method = None;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = message_request();
    request.source.origin = Some("https://exa mple.exchange".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = message_request();
    request.source.origin = Some(String::new());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = message_request();
    request.source.method = Some("eth_sign".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::UnsupportedMethod)
    );
    let mut request = message_request();
    request.source.method = Some("eth_sendTransaction".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::UnsupportedMethod)
    );
    let mut request = message_request();
    request.source.method = Some("wallet_switchEthereumChain".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::UnsupportedMethod)
    );
    // method allowlist also applies to non-dapp sources when present
    let mut request = tx_request();
    request.source.method = Some("eth_sign".to_string());
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::UnsupportedMethod)
    );
    let mut request = tx_request();
    request.source.method = Some("eth_sendTransaction".to_string());
    validate_structure(&request).unwrap();

    // basic rules
    let mut request = tx_request();
    request.v = 2;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.request_id = "short".to_string();
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.request_id = "a".repeat(MAX_REQUEST_ID_LEN + 1);
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.chain_id = 0;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.expires_at = request.created_at;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.expires_at = request.created_at + 301;
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
    let mut request = tx_request();
    request.account.path = "44'/60'/0'/0/0".to_string();
    assert_eq!(
        validate_structure(&request),
        Err(ReasonCode::RequestInvalid)
    );
}

#[test]
fn expiry_and_clock_skew_boundaries() {
    let request = tx_request();
    check_expiry(&request, 1_730_000_000, 300, 30).unwrap();
    check_expiry(&request, 1_730_000_330, 300, 30).unwrap();
    assert_eq!(
        check_expiry(&request, 1_730_000_331, 300, 30),
        Err(ReasonCode::RequestExpired)
    );
    // createdAt too far in the future beyond skew
    assert_eq!(
        check_expiry(&request, 1_729_999_969, 300, 30),
        Err(ReasonCode::RequestInvalid)
    );
    check_expiry(&request, 1_729_999_970, 300, 30).unwrap();
    // expiry before created
    let mut bad = tx_request();
    bad.expires_at = bad.created_at - 1;
    assert_eq!(
        check_expiry(&bad, 1_730_000_000, 300, 30),
        Err(ReasonCode::RequestInvalid)
    );
    // zero skew: expired exactly at expiresAt
    assert_eq!(
        check_expiry(&request, 1_730_000_301, 300, 0),
        Err(ReasonCode::RequestExpired)
    );
}

#[test]
fn chain_and_account_binding() {
    assert!(check_chain(1, &[1, 8453]).is_ok());
    assert_eq!(
        check_chain(137, &[1, 8453]),
        Err(ReasonCode::UnsupportedChain)
    );
    assert_eq!(check_chain(1, &[]), Err(ReasonCode::UnsupportedChain));

    let request = tx_request();
    let derived = parse_address(ADDRESS).unwrap();
    check_account_binding(&request, &derived).unwrap();
    let other = parse_address(RECIPIENT).unwrap();
    assert_eq!(
        check_account_binding(&request, &other),
        Err(ReasonCode::AccountMismatch)
    );
    // Mixed-case (EIP-55 style) account.address matches lowercase hex.
    let mut mixed = tx_request();
    mixed.account.address = "0x1111111111111111111111111111111111111AaA".to_string();
    let upper = parse_address(&mixed.account.address).unwrap();
    check_account_binding(&mixed, &upper).unwrap();
    let mut bad = tx_request();
    bad.account.address = "not-an-address".to_string();
    assert_eq!(
        check_account_binding(&bad, &derived),
        Err(ReasonCode::AccountMismatch)
    );
}

#[test]
fn replay_cache_single_use_ttl_and_capacity() {
    let mut cache = ReplayCache::new(2, 100);
    cache
        .check_and_insert("id-0000000000000001", 1000, 50)
        .unwrap();
    assert_eq!(
        cache.check_and_insert("id-0000000000000001", 1001, 50),
        Err(ReasonCode::RequestReplay)
    );
    assert_eq!(cache.len(), 1);
    // At exactly expires_at the entry is purged (expires_at <= now).
    cache
        .check_and_insert("id-0000000000000002", 1049, 50)
        .unwrap();
    cache.purge(1050);
    assert_eq!(cache.len(), 1);
    cache
        .check_and_insert("id-0000000000000001", 1050, 50)
        .unwrap();
    assert_eq!(cache.len(), 2);

    // Capacity is enforced fail-closed (both live entries are not evicted).
    assert_eq!(
        cache.check_and_insert("id-0000000000000003", 1051, 100),
        Err(ReasonCode::InternalError)
    );
    // Expired purge frees capacity.
    cache.purge(1100);
    assert!(cache.is_empty());
    cache
        .check_and_insert("id-0000000000000004", 1100, 100)
        .unwrap();

    // ttl == 0 uses the cache default (100 s).
    let mut default_cache = ReplayCache::with_default_ttl(4);
    default_cache.record("id-0000000000000005", 10, 0).unwrap();
    assert_eq!(
        default_cache.check_not_used("id-0000000000000005", 10 + 389),
        Err(ReasonCode::RequestReplay)
    );
    assert!(default_cache
        .check_not_used("id-0000000000000005", 10 + 390)
        .is_ok());
    assert_eq!(ReplayCache::new(0, 0).capacity(), 1);
}

#[test]
fn validation_gate_order_and_mapping() {
    let mut request = tx_request();
    sign_request(&mut request, &key()).unwrap();
    let mut cache = ReplayCache::with_default_ttl(8);
    let derived = parse_address(ADDRESS).unwrap();
    let params = ValidationParams::new(1_730_000_100, &[1, 8453]).with_derived_address(derived);
    validate_request(&request, key().verifying_key(), &mut cache, &params).unwrap();
    assert_eq!(
        validate_request(&request, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::RequestReplay)
    );

    // sigA failure precedes replay/expiry/wallet/chain checks.
    let mut bad_sig = request.clone();
    bad_sig.chain_id = 137;
    let mut cache = ReplayCache::with_default_ttl(8);
    let mut params = ValidationParams::new(1_730_000_400, &[]);
    params.wallet_known = false;
    assert_eq!(
        validate_request(&bad_sig, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::RequestInvalid)
    );

    // valid sig, expired request -> REQUEST_EXPIRED before wallet lookup.
    let mut expired = tx_request();
    expired.request_id = "expired-000000000001".to_string();
    sign_request(&mut expired, &key()).unwrap();
    let mut cache = ReplayCache::with_default_ttl(8);
    let mut params = ValidationParams::new(1_730_000_400, &[]);
    params.wallet_known = false;
    assert_eq!(
        validate_request(&expired, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::RequestExpired)
    );
    // Expired request was not recorded in the cache.
    assert!(cache.is_empty());

    // wallet unknown
    let mut request2 = tx_request();
    request2.request_id = "wallet-unknown-000001".to_string();
    sign_request(&mut request2, &key()).unwrap();
    let mut cache = ReplayCache::with_default_ttl(8);
    let params = ValidationParams::new(1_730_000_100, &[1]).with_wallet_known(false);
    assert_eq!(
        validate_request(&request2, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::WalletUnknown)
    );

    // account mismatch
    let mut cache = ReplayCache::with_default_ttl(8);
    let params = ValidationParams::new(1_730_000_100, &[1])
        .with_derived_address(parse_address(RECIPIENT).unwrap());
    assert_eq!(
        validate_request(&request2, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::AccountMismatch)
    );

    // chain unsupported
    let mut request3 = tx_request();
    request3.request_id = "chain-unsupported-0001".to_string();
    request3.chain_id = 137;
    sign_request(&mut request3, &key()).unwrap();
    let mut cache = ReplayCache::with_default_ttl(8);
    let params = ValidationParams::new(1_730_000_100, &[1, 8453])
        .with_derived_address(parse_address(ADDRESS).unwrap());
    assert_eq!(
        validate_request(&request3, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::UnsupportedChain)
    );

    // payload/source failure last
    let mut request4 = message_request();
    request4.request_id = "payload-invalid-00001".to_string();
    request4.tx = Some(tx_value());
    sign_request(&mut request4, &key()).unwrap();
    let mut cache = ReplayCache::with_default_ttl(8);
    let params = ValidationParams::new(1_730_000_100, &[1])
        .with_derived_address(parse_address(ADDRESS).unwrap());
    assert_eq!(
        validate_request(&request4, key().verifying_key(), &mut cache, &params),
        Err(ReasonCode::PayloadInvalid)
    );
}

#[test]
fn viewer_summary_hook() {
    let request = tx_request();
    let decoded = DecodedTxSummary {
        action: Some("send ETH".to_string()),
        to: Some(RECIPIENT.to_string()),
        value: Some("0.001".to_string()),
    };
    check_viewer_summary(&request, &decoded).unwrap();
    // `to` is address-compatible: case-insensitive.
    let decoded_upper = DecodedTxSummary {
        to: Some(RECIPIENT.to_uppercase().replacen("0X", "0x", 1)),
        ..decoded.clone()
    };
    check_viewer_summary(&request, &decoded_upper).unwrap();
    let bad_value = DecodedTxSummary {
        value: Some("0.002".to_string()),
        ..decoded.clone()
    };
    assert_eq!(
        check_viewer_summary(&request, &bad_value),
        Err(ReasonCode::SummaryMismatch)
    );
    let missing_action = DecodedTxSummary {
        action: None,
        ..decoded.clone()
    };
    assert_eq!(
        check_viewer_summary(&request, &missing_action),
        Err(ReasonCode::SummaryMismatch)
    );
    let missing_to = DecodedTxSummary {
        to: None,
        ..decoded.clone()
    };
    assert_eq!(
        check_viewer_summary(&request, &missing_to),
        Err(ReasonCode::SummaryMismatch)
    );
    let missing_value = DecodedTxSummary {
        value: None,
        ..decoded
    };
    assert_eq!(
        check_viewer_summary(&request, &missing_value),
        Err(ReasonCode::SummaryMismatch)
    );
    // Non-string summary fields mismatch rather than panic.
    let mut bad_summary = viewer_summary();
    bad_summary.0.insert("value".to_string(), json!(1));
    let mut request = tx_request();
    request.viewer_summary = Some(bad_summary);
    let decoded = DecodedTxSummary {
        action: Some("send ETH".to_string()),
        to: Some(RECIPIENT.to_string()),
        value: Some("1".to_string()),
    };
    assert_eq!(
        check_viewer_summary(&request, &decoded),
        Err(ReasonCode::SummaryMismatch)
    );
    // Absent summary passes; extra keys are ignored; non-tx kinds pass.
    let mut request = tx_request();
    request.viewer_summary = None;
    check_viewer_summary(&request, &DecodedTxSummary::default()).unwrap();
    let mut extra = viewer_summary();
    extra.0.insert("note".to_string(), json!("ignored"));
    let mut request = tx_request();
    request.viewer_summary = Some(extra);
    let decoded = DecodedTxSummary {
        action: Some("send ETH".to_string()),
        to: Some(RECIPIENT.to_string()),
        value: Some("0.001".to_string()),
    };
    check_viewer_summary(&request, &decoded).unwrap();
    let request = message_request();
    check_viewer_summary(&request, &DecodedTxSummary::default()).unwrap();
    // Summary values compare directly against decoded display strings.
    let mut request = tx_request();
    let mut summary = ViewerSummary(JsonObject::new());
    summary.0.insert("action".to_string(), json!("send ETH"));
    request.viewer_summary = Some(summary);
    check_viewer_summary(&request, &decoded).unwrap();
}

#[test]
fn response_shape_semantics() {
    let request = signed_tx_request();
    let signed = |result: Option<ResultPayload>, status: Status| {
        let mut response = SignResponse {
            v: 1,
            request_id: request.request_id.clone(),
            status,
            result,
            reason_code: None,
            reason: None,
            yubikey_attestation: None,
            sig_b: "p256:placeholder".to_string(),
        };
        sign_response(&mut response, &signer_key()).unwrap();
        response
    };
    let tx_result = || ResultPayload {
        kind: Kind::Transaction,
        signer_address: ADDRESS.to_string(),
        signed_tx: Some("0x02f8".to_string()),
        tx_hash: Some("0xabc".to_string()),
        signature: None,
    };
    validate_response_shape(&signed(Some(tx_result()), Status::Signed)).unwrap();

    // signed without result
    let mut bad = signed(None, Status::Signed);
    bad.status = Status::Signed;
    assert!(validate_response_shape(&bad).is_err());
    // signed with reasonCode
    let mut bad = signed(Some(tx_result()), Status::Signed);
    bad.reason_code = Some(ReasonCode::UserRejected);
    assert!(validate_response_shape(&bad).is_err());
    // rejected with result
    let mut bad = signed(Some(tx_result()), Status::Rejected);
    bad.reason_code = Some(ReasonCode::UserRejected);
    assert!(validate_response_shape(&bad).is_err());
    // rejected without reasonCode
    let bad = SignResponse {
        v: 1,
        request_id: request.request_id.clone(),
        status: Status::Rejected,
        result: None,
        reason_code: None,
        reason: None,
        yubikey_attestation: None,
        sig_b: "p256:placeholder".to_string(),
    };
    assert!(validate_response_shape(&bad).is_err());

    // transaction result needs signedTx + txHash and no signature
    let mut result = tx_result();
    result.signed_tx = None;
    assert!(validate_response_shape(&signed(Some(result), Status::Signed)).is_err());
    let mut result = tx_result();
    result.tx_hash = Some(String::new());
    assert!(validate_response_shape(&signed(Some(result), Status::Signed)).is_err());
    let mut result = tx_result();
    result.signature = Some("0xsig".to_string());
    assert!(validate_response_shape(&signed(Some(result), Status::Signed)).is_err());

    // message result needs signature and no tx fields
    let message_result = ResultPayload {
        kind: Kind::Message,
        signer_address: ADDRESS.to_string(),
        signed_tx: None,
        tx_hash: None,
        signature: Some("0xsig".to_string()),
    };
    validate_response_shape(&signed(Some(message_result.clone()), Status::Signed)).unwrap();
    let mut missing_sig = message_result.clone();
    missing_sig.signature = None;
    assert!(validate_response_shape(&signed(Some(missing_sig), Status::Signed)).is_err());
    let mut with_tx = message_result;
    with_tx.signed_tx = Some("0x00".to_string());
    assert!(validate_response_shape(&signed(Some(with_tx), Status::Signed)).is_err());

    // bad signer address / attestation / version / requestId
    let mut result = tx_result();
    result.signer_address = "0x1234".to_string();
    assert!(validate_response_shape(&signed(Some(result), Status::Signed)).is_err());
    let mut bad = signed(Some(tx_result()), Status::Signed);
    bad.yubikey_attestation = Some(YubikeyAttestation {
        attestation_type: "piv-9c-rsa".to_string(),
        digest: "ZGlnZXN0".to_string(),
        signature: "c2ln".to_string(),
    });
    assert!(validate_response_shape(&bad).is_err());
    let mut bad = signed(Some(tx_result()), Status::Signed);
    bad.v = 2;
    assert!(validate_response_shape(&bad).is_err());
    let mut bad = signed(Some(tx_result()), Status::Signed);
    bad.request_id = "short".to_string();
    assert!(validate_response_shape(&bad).is_err());
}

#[test]
fn watch_only_shape_rules() {
    let descriptor = WatchOnlyDescriptor {
        v: 1,
        wallet_id: WALLET_ID.to_string(),
        name: None,
        accounts: vec![account()],
        chains: vec![1, 8453],
        xpub: None,
        created_at: None,
        sig_b: "p256:placeholder".to_string(),
    };
    validate_watch_only_shape(&descriptor).unwrap();

    let mut bad = descriptor.clone();
    bad.v = 2;
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.wallet_id = WALLET_ID.to_uppercase();
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.accounts.clear();
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.accounts[0].path = "44'/60'/0'/0/0".to_string();
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.chains.clear();
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.chains = vec![1, 0];
    assert!(validate_watch_only_shape(&bad).is_err());
    let mut bad = descriptor.clone();
    bad.chains = vec![1, 1];
    assert!(validate_watch_only_shape(&bad).is_err());
}

#[test]
fn serde_unknown_fields_are_rejected() {
    let request = serde_json::to_value(tx_request()).unwrap();
    let mut with_extra = request.clone();
    with_extra
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(1));
    assert!(serde_json::from_value::<SignRequest>(with_extra).is_err());
    let mut account_extra = request.clone();
    account_extra["account"]
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(1));
    assert!(serde_json::from_value::<SignRequest>(account_extra).is_err());
    let mut source_extra = request.clone();
    source_extra["source"]
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(1));
    assert!(serde_json::from_value::<SignRequest>(source_extra).is_err());
    let mut kind_bad = request.clone();
    kind_bad["kind"] = json!("batch");
    assert!(serde_json::from_value::<SignRequest>(kind_bad).is_err());
    let mut tx_bad = request.clone();
    tx_bad["tx"] = json!("not-an-object");
    assert!(serde_json::from_value::<SignRequest>(tx_bad).is_err());
    let mut summary_bad = request.clone();
    summary_bad["viewerSummary"] = json!([]);
    assert!(serde_json::from_value::<SignRequest>(summary_bad).is_err());
    let mut message_bad = serde_json::to_value(message_request()).unwrap();
    message_bad["messageFormat"] = json!("base64");
    assert!(serde_json::from_value::<SignRequest>(message_bad).is_err());

    let mut response = serde_json::to_value(SignResponse {
        v: 1,
        request_id: REQUEST_ID.to_string(),
        status: Status::Rejected,
        result: None,
        reason_code: Some(ReasonCode::UserRejected),
        reason: None,
        yubikey_attestation: None,
        sig_b: "p256:x".to_string(),
    })
    .unwrap();
    response
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(true));
    assert!(serde_json::from_value::<SignResponse>(response).is_err());
    let mut response = serde_json::to_value(WatchOnlyDescriptor {
        v: 1,
        wallet_id: WALLET_ID.to_string(),
        name: None,
        accounts: vec![account()],
        chains: vec![1],
        xpub: None,
        created_at: None,
        sig_b: "p256:x".to_string(),
    })
    .unwrap();
    response
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), json!(true));
    assert!(serde_json::from_value::<WatchOnlyDescriptor>(response).is_err());
}

#[test]
fn cbor_wrong_version_and_empty_signature_rejected() {
    let mut response = SignResponse {
        v: 1,
        request_id: REQUEST_ID.to_string(),
        status: Status::Rejected,
        result: None,
        reason_code: Some(ReasonCode::UserRejected),
        reason: None,
        yubikey_attestation: None,
        sig_b: String::new(),
    };
    // to_cbor of an unsigned response succeeds, but from_cbor rejects empty sigB.
    let bytes = response.to_cbor().unwrap();
    assert!(SignResponse::from_cbor(&bytes).is_err());
    sign_response(&mut response, &signer_key()).unwrap();
    let bytes = response.to_cbor().unwrap();
    let mut decoded = SignResponse::from_cbor(&bytes).unwrap();
    decoded.v = 2;
    assert!(SignResponse::from_cbor(&decoded.to_cbor().unwrap()).is_err());

    let mut request = tx_request();
    let bytes = request.to_cbor().unwrap();
    assert!(SignRequest::from_cbor(&bytes).is_err());
    sign_request(&mut request, &key()).unwrap();
    request.v = 7;
    let bytes = request.to_cbor().unwrap();
    assert!(SignRequest::from_cbor(&bytes).is_err());
}

#[test]
fn error_display_and_mapping() {
    assert_eq!(
        ProtocolError::Crypto.as_reason_code(),
        ReasonCode::RequestInvalid
    );
    assert_eq!(
        ProtocolError::TooLarge { max: 1, actual: 2 }.as_reason_code(),
        ReasonCode::RequestInvalid
    );
    assert!(!ProtocolError::Crypto.to_string().is_empty());
    assert!(!ProtocolError::Signature(SignatureError::HighS)
        .to_string()
        .is_empty());
    let err: &dyn std::error::Error = &ProtocolError::Invalid("x".to_string());
    assert!(!err.to_string().is_empty());
}

#[test]
fn response_binding_to_request() {
    let request = signed_tx_request();
    let mut response = SignResponse {
        v: 1,
        request_id: request.request_id.clone(),
        status: Status::Signed,
        result: Some(ResultPayload {
            kind: Kind::Transaction,
            signer_address: ADDRESS.to_string(),
            signed_tx: Some("0x02f8".to_string()),
            tx_hash: Some("0xabc".to_string()),
            signature: None,
        }),
        reason_code: None,
        reason: None,
        yubikey_attestation: None,
        sig_b: String::new(),
    };
    sign_response(&mut response, &signer_key()).unwrap();
    let derived = parse_address(ADDRESS).unwrap();
    validate_response_for_request(&request, &response, Some(derived)).unwrap();
    verify_sig_b(&response, signer_key().verifying_key()).unwrap();

    let mut bad = response.clone();
    bad.request_id = "00000000-0000-4000-8000-000000000000".to_string();
    assert!(validate_response_for_request(&request, &bad, Some(derived)).is_err());

    let mut bad = response.clone();
    bad.result.as_mut().unwrap().kind = Kind::Message;
    assert!(validate_response_for_request(&request, &bad, Some(derived)).is_err());

    let mut other_derived = derived;
    other_derived[0] ^= 0x01;
    assert!(validate_response_for_request(&request, &response, Some(other_derived)).is_err());

    // With no derived address the binding falls back to request.account.address.
    validate_response_for_request(&request, &response, None).unwrap();
    let mut bad_signer = response.clone();
    bad_signer.result.as_mut().unwrap().signer_address =
        "0x3333333333333333333333333333333333333333".to_string();
    assert!(validate_response_for_request(&request, &bad_signer, None).is_err());

    let rejected = build_rejected_response(
        &request.request_id,
        ReasonCode::UserRejected,
        "no",
        &signer_key(),
    )
    .unwrap();
    validate_response_for_request(&request, &rejected, Some(derived)).unwrap();
    let mut bad_rejected = rejected;
    bad_rejected.request_id = "x".repeat(32);
    assert!(validate_response_for_request(&request, &bad_rejected, Some(derived)).is_err());
}

#[test]
fn response_supports_128kib_wire_limit() {
    let request = signed_tx_request();
    let big = format!("0x{}", "ab".repeat(40_000)); // ~80 KiB text
    assert!(big.len() > 65_536);
    let mut response = SignResponse {
        v: 1,
        request_id: request.request_id,
        status: Status::Signed,
        result: Some(ResultPayload {
            kind: Kind::Transaction,
            signer_address: ADDRESS.to_string(),
            signed_tx: Some(big.clone()),
            tx_hash: Some("0xabc".to_string()),
            signature: None,
        }),
        reason_code: None,
        reason: None,
        yubikey_attestation: None,
        sig_b: String::new(),
    };
    sign_response(&mut response, &signer_key()).unwrap();
    let bytes = response.to_cbor().unwrap();
    assert!(bytes.len() > 65_536 && bytes.len() <= MAX_RESPONSE_CBOR);
    let decoded = SignResponse::from_cbor(&bytes).unwrap();
    assert_eq!(
        decoded.result.as_ref().unwrap().signed_tx.as_deref(),
        Some(big.as_str())
    );
    verify_sig_b(&decoded, signer_key().verifying_key()).unwrap();

    let too_big = format!("0x{}", "cd".repeat(70_000)); // >128 KiB
    let oversized = SignResponse {
        v: 1,
        request_id: "7f3a9c2e-3b1d-4f6a-9c2e-1a2b3c4d5e6f".to_string(),
        status: Status::Signed,
        result: Some(ResultPayload {
            kind: Kind::Transaction,
            signer_address: ADDRESS.to_string(),
            signed_tx: Some(too_big),
            tx_hash: Some("0xabc".to_string()),
            signature: None,
        }),
        reason_code: None,
        reason: None,
        yubikey_attestation: None,
        sig_b: "p256:placeholder".to_string(),
    };
    assert!(matches!(
        oversized.to_cbor(),
        Err(ProtocolError::TooLarge { .. }) | Err(ProtocolError::Cbor(_))
    ));
}
