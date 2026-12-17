//! Integration tests driven by the JSON vectors in `tests/vectors/`.

use std::fs;
use std::path::PathBuf;

use serde_json::Value as JsonValue;
use wallet_protocol::*;

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join(name)
}

fn load_json(name: &str) -> JsonValue {
    let path = vector_path(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("parse {}: {error}", path.display()))
}

/// Load a schema-marked fixture and remove the `schema` marker.
fn load_instance(name: &str) -> JsonValue {
    let mut value = load_json(name);
    let object = value.as_object_mut().expect("fixture object");
    object.remove("schema");
    value
}

fn reason_from_str(text: &str) -> ReasonCode {
    *ReasonCode::ALL
        .iter()
        .find(|code| code.as_str() == text)
        .unwrap_or_else(|| panic!("unknown reason code {text}"))
}

fn signature_error_from_str(text: &str) -> SignatureError {
    match text {
        "WrongPrefix" => SignatureError::WrongPrefix,
        "InvalidBase64" => SignatureError::InvalidBase64,
        "WrongLength" => SignatureError::WrongLength,
        "HighS" => SignatureError::HighS,
        "InvalidSignature" => SignatureError::InvalidSignature,
        "VerificationFailed" => SignatureError::VerificationFailed,
        other => panic!("unknown signature error {other}"),
    }
}

struct TestKeys {
    requester_vk: VerifyingKey,
    signer_vk: VerifyingKey,
}

fn test_keys() -> TestKeys {
    let kat = load_json("keys-and-digests.json");
    let requester =
        signing_key_from_seed(kat["requesterSeedUtf8"].as_str().unwrap().as_bytes()).unwrap();
    let signer = signing_key_from_seed(kat["signerSeedUtf8"].as_str().unwrap().as_bytes()).unwrap();
    let other = signing_key_from_seed(kat["otherSeedUtf8"].as_str().unwrap().as_bytes()).unwrap();
    let requester_vk = *requester.verifying_key();
    let signer_vk = *signer.verifying_key();
    let other_vk = *other.verifying_key();
    assert_eq!(
        encode_verifying_key(&requester_vk),
        kat["requesterPublicKey"].as_str().unwrap()
    );
    assert_eq!(
        encode_verifying_key(&signer_vk),
        kat["signerPublicKey"].as_str().unwrap()
    );
    assert_eq!(
        encode_verifying_key(&other_vk),
        kat["otherPublicKey"].as_str().unwrap()
    );
    for key in [
        kat["requesterPublicKey"].as_str().unwrap(),
        kat["signerPublicKey"].as_str().unwrap(),
        kat["otherPublicKey"].as_str().unwrap(),
    ] {
        let decoded = decode_verifying_key(key).unwrap();
        assert_eq!(encode_verifying_key(&decoded), key);
    }
    TestKeys {
        requester_vk,
        signer_vk,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn happy_request_vectors_verify_roundtrip_and_digests() {
    let keys = test_keys();
    let kat = load_json("keys-and-digests.json");
    let request_digests = kat["requestDigests"].as_array().unwrap();
    assert_eq!(request_digests.len(), 3);

    for item in request_digests {
        let name = item["fixture"].as_str().unwrap();
        let fixture = load_json(name);
        assert!(
            fixture.get("schema").is_some(),
            "{name} must carry the schema marker"
        );
        let request: SignRequest = serde_json::from_value(load_instance(name)).unwrap();
        let digest = request_signing_digest(&request).unwrap();
        assert_eq!(
            hex_lower(&digest),
            item["digestHex"].as_str().unwrap(),
            "{name} digest mismatch"
        );
        verify_sig_a(&request, &keys.requester_vk).unwrap();
        validate_structure(&request).unwrap();

        let bytes = request.to_cbor().unwrap();
        let decoded = SignRequest::from_cbor(&bytes).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(decoded.to_cbor().unwrap(), bytes);
        verify_sig_a(&decoded, &keys.requester_vk).unwrap();
        assert!(verify_sig_a(&decoded, &keys.signer_vk).is_err());
    }

    // Transaction fixture matches the protocol example's transaction shape.
    let tx_request: SignRequest =
        serde_json::from_value(load_instance("sign-request-transaction.json")).unwrap();
    assert_eq!(tx_request.kind, Kind::Transaction);
    assert_eq!(tx_request.chain_id, 1);
    assert_eq!(tx_request.account.path, "m/44'/60'/0'/0/0");
    assert_eq!(tx_request.source.source_type, SourceType::Viewer);

    // Message fixture is a dApp personal_sign request.
    let msg_request: SignRequest =
        serde_json::from_value(load_instance("sign-request-message.json")).unwrap();
    assert_eq!(msg_request.kind, Kind::Message);
    assert_eq!(msg_request.message_format, Some(MessageFormat::Utf8));
    assert_eq!(msg_request.source.source_type, SourceType::Dapp);
    assert_eq!(msg_request.source.method.as_deref(), Some("personal_sign"));

    // Typed-data fixture is a dApp eth_signTypedData_v4 request.
    let td_request: SignRequest =
        serde_json::from_value(load_instance("sign-request-typed-data.json")).unwrap();
    assert_eq!(td_request.kind, Kind::TypedData);
    assert_eq!(
        td_request.source.method.as_deref(),
        Some("eth_signTypedData_v4")
    );
}

#[test]
fn happy_response_and_watch_only_vectors_verify_roundtrip() {
    let keys = test_keys();
    let kat = load_json("keys-and-digests.json");
    for item in kat["responseDigests"].as_array().unwrap() {
        let name = item["fixture"].as_str().unwrap();
        let response: SignResponse = serde_json::from_value(load_instance(name)).unwrap();
        let digest = response_signing_digest(&response).unwrap();
        assert_eq!(
            hex_lower(&digest),
            item["digestHex"].as_str().unwrap(),
            "{name} digest mismatch"
        );
        validate_response_shape(&response).unwrap();
        verify_sig_b(&response, &keys.signer_vk).unwrap();
        assert!(verify_sig_b(&response, &keys.requester_vk).is_err());
        let bytes = response.to_cbor().unwrap();
        let decoded = SignResponse::from_cbor(&bytes).unwrap();
        assert_eq!(decoded, response);
        verify_sig_b(&decoded, &keys.signer_vk).unwrap();
        assert_eq!(decoded.to_cbor().unwrap(), bytes);
    }

    let signed: SignResponse =
        serde_json::from_value(load_instance("sign-response-signed.json")).unwrap();
    assert_eq!(signed.status, Status::Signed);
    let result = signed.result.as_ref().unwrap();
    assert_eq!(result.kind, Kind::Transaction);
    assert!(result.signed_tx.as_deref().unwrap().starts_with("0x02"));
    assert!(signed.yubikey_attestation.is_some());

    let message: SignResponse =
        serde_json::from_value(load_instance("sign-response-message.json")).unwrap();
    assert_eq!(message.status, Status::Signed);
    assert_eq!(message.result.as_ref().unwrap().kind, Kind::Message);
    validate_response_shape(&message).unwrap();
    verify_sig_b(&message, &keys.signer_vk).unwrap();
    let message_bytes = message.to_cbor().unwrap();
    assert_eq!(SignResponse::from_cbor(&message_bytes).unwrap(), message);

    let rejected: SignResponse =
        serde_json::from_value(load_instance("sign-response-rejected.json")).unwrap();
    assert_eq!(rejected.status, Status::Rejected);
    assert_eq!(rejected.reason_code, Some(ReasonCode::UserRejected));
    assert!(rejected.result.is_none());
    validate_response_shape(&rejected).unwrap();

    let descriptor: WatchOnlyDescriptor =
        serde_json::from_value(load_instance("watch-only.json")).unwrap();
    validate_watch_only_shape(&descriptor).unwrap();
    let digest = watch_only_signing_digest(&descriptor).unwrap();
    assert_eq!(
        hex_lower(&digest),
        kat["watchOnlyDigestHex"].as_str().unwrap()
    );
    verify_watch_only(&descriptor, &keys.signer_vk).unwrap();
    assert!(verify_watch_only(&descriptor, &keys.requester_vk).is_err());
    let bytes = descriptor.to_cbor().unwrap();
    let decoded = WatchOnlyDescriptor::from_cbor(&bytes).unwrap();
    assert_eq!(decoded, descriptor);
    verify_watch_only(&decoded, &keys.signer_vk).unwrap();
}

#[test]
fn request_validation_gate_cases() {
    let keys = test_keys();
    let root = load_json("request-cases.json");
    let defaults = &root["defaults"];
    let cases = root["cases"].as_array().unwrap();
    assert!(cases.len() >= 25, "request vector coverage");

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let request: SignRequest = serde_json::from_value(case["request"].clone())
            .unwrap_or_else(|error| panic!("{name}: request deserialize: {error}"));

        let mut now = defaults["now"].as_u64().unwrap();
        let mut max_validity = defaults["maxValidity"].as_u64().unwrap();
        let mut clock_skew = defaults["clockSkew"].as_u64().unwrap();
        let mut wallet_known = defaults["walletKnown"].as_bool().unwrap();
        let mut whitelist: Vec<u64> = defaults["chainWhitelist"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_u64().unwrap())
            .collect();
        let mut derived = parse_address(defaults["derivedAddress"].as_str().unwrap());
        if let Some(overrides) = case.get("params").and_then(|value| value.as_object()) {
            if let Some(value) = overrides.get("now").and_then(JsonValue::as_u64) {
                now = value;
            }
            if let Some(value) = overrides.get("maxValidity").and_then(JsonValue::as_u64) {
                max_validity = value;
            }
            if let Some(value) = overrides.get("clockSkew").and_then(JsonValue::as_u64) {
                clock_skew = value;
            }
            if let Some(value) = overrides.get("walletKnown").and_then(JsonValue::as_bool) {
                wallet_known = value;
            }
            if let Some(list) = overrides
                .get("chainWhitelist")
                .and_then(JsonValue::as_array)
            {
                whitelist = list
                    .iter()
                    .map(|value| value.as_u64().expect("chain id"))
                    .collect();
            }
            if let Some(address) = overrides.get("derivedAddress").and_then(JsonValue::as_str) {
                derived = parse_address(address);
            }
        }
        let params = ValidationParams {
            now,
            max_validity,
            clock_skew,
            chain_whitelist: &whitelist,
            wallet_known,
            derived_address: derived,
        };
        let expected = case["expected"].as_str().unwrap();
        let repeat = case.get("repeat").and_then(JsonValue::as_u64).unwrap_or(1);
        let post_summary = case
            .get("postSummaryCheck")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let mut cache = ReplayCache::with_default_ttl(64);
        let vk = &keys.requester_vk;

        if repeat >= 2 {
            validate_request(&request, vk, &mut cache, &params)
                .unwrap_or_else(|code| panic!("{name}: first use must pass, got {code}"));
            let second = validate_request(&request, vk, &mut cache, &params);
            assert_eq!(second, Err(reason_from_str(expected)), "{name}: second use");
        } else if post_summary {
            validate_request(&request, vk, &mut cache, &params)
                .unwrap_or_else(|code| panic!("{name}: gate must pass, got {code}"));
            let decoded_value = &case["decodedSummary"];
            let decoded = DecodedTxSummary {
                action: decoded_value
                    .get("action")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned),
                to: decoded_value
                    .get("to")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned),
                value: decoded_value
                    .get("value")
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned),
            };
            let got = check_viewer_summary(&request, &decoded);
            if expected == "OK" {
                assert!(got.is_ok(), "{name}: expected summary match, got {got:?}");
            } else {
                assert_eq!(got, Err(reason_from_str(expected)), "{name}: summary check");
            }
        } else if expected == "OK" {
            validate_request(&request, vk, &mut cache, &params)
                .unwrap_or_else(|code| panic!("{name}: expected OK, got {code}"));
        } else {
            let got = validate_request(&request, vk, &mut cache, &params);
            assert_eq!(got, Err(reason_from_str(expected)), "{name}");
        }
    }
}

#[test]
fn unknown_fields_and_size_limit_vectors() {
    let unknown_request = load_json("unknown-field-request.json");
    let result = serde_json::from_value::<SignRequest>(unknown_request["request"].clone());
    assert!(result.is_err(), "unknown request field must be rejected");
    let unknown_response = load_json("unknown-field-response.json");
    let result = serde_json::from_value::<SignResponse>(unknown_response["response"].clone());
    assert!(result.is_err(), "unknown response field must be rejected");

    let limits = load_json("size-limits.json");
    let request_over = limits["requestOverSize"].as_u64().unwrap() as usize;
    let request_max = limits["requestMax"].as_u64().unwrap() as usize;
    let response_over = limits["responseOverSize"].as_u64().unwrap() as usize;
    let response_max = limits["responseMax"].as_u64().unwrap() as usize;
    let watch_over = limits["watchOnlyOverSize"].as_u64().unwrap() as usize;
    let watch_max = limits["watchOnlyMax"].as_u64().unwrap() as usize;
    assert_eq!(request_max, MAX_REQUEST_CBOR);
    assert_eq!(response_max, MAX_RESPONSE_CBOR);
    assert_eq!(watch_max, MAX_WATCH_ONLY_CBOR);

    assert_eq!(
        SignRequest::from_cbor(&vec![0u8; request_over]),
        Err(ProtocolError::TooLarge {
            max: request_max,
            actual: request_over,
        })
    );
    assert_eq!(
        SignResponse::from_cbor(&vec![0u8; response_over]),
        Err(ProtocolError::TooLarge {
            max: response_max,
            actual: response_over,
        })
    );
    assert_eq!(
        WatchOnlyDescriptor::from_cbor(&vec![0u8; watch_over]),
        Err(ProtocolError::TooLarge {
            max: watch_max,
            actual: watch_over,
        })
    );

    // Trailing bytes after a valid CBOR request are rejected.
    let request: SignRequest =
        serde_json::from_value(load_instance("sign-request-transaction.json")).unwrap();
    let mut bytes = request.to_cbor().unwrap();
    bytes.push(0x00);
    assert!(matches!(
        SignRequest::from_cbor(&bytes),
        Err(ProtocolError::Cbor(_))
    ));

    // A non-canonical re-encoding is rejected by the canonical equality check.
    let instance = load_instance("sign-request-transaction.json");
    let mut with_null = instance;
    with_null
        .as_object_mut()
        .unwrap()
        .insert("typedData".to_string(), JsonValue::Null);
    let value = json_to_test_cbor(&with_null);
    let noncanonical = wallet_cbor::encode(&value).unwrap();
    assert!(matches!(
        SignRequest::from_cbor(&noncanonical),
        Err(ProtocolError::NonCanonical(_))
    ));
}

fn json_to_test_cbor(value: &JsonValue) -> wallet_cbor::Value {
    use wallet_cbor::Value as Cbor;
    match value {
        JsonValue::Null => Cbor::Null,
        JsonValue::Bool(flag) => Cbor::Bool(*flag),
        JsonValue::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Cbor::Unsigned(unsigned)
            } else {
                Cbor::Negative(number.as_i64().unwrap())
            }
        }
        JsonValue::String(text) => Cbor::Text(text.clone()),
        JsonValue::Array(items) => Cbor::Array(items.iter().map(json_to_test_cbor).collect()),
        JsonValue::Object(map) => Cbor::Map(
            map.iter()
                .map(|(key, value)| (Cbor::Text(key.clone()), json_to_test_cbor(value)))
                .collect(),
        ),
    }
}

#[test]
fn response_tamper_and_signature_vectors() {
    let keys = test_keys();
    let root = load_json("response-cases.json");
    let cases = root["cases"].as_array().unwrap();
    assert!(cases.len() >= 8, "response vector coverage");

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let response: SignResponse = serde_json::from_value(case["response"].clone())
            .unwrap_or_else(|error| panic!("{name}: response deserialize: {error}"));
        validate_response_shape(&response)
            .unwrap_or_else(|error| panic!("{name}: response body unexpectedly invalid: {error}"));
        let result = verify_sig_b(&response, &keys.signer_vk);
        let expected = signature_error_from_str(case["expected"].as_str().unwrap());
        assert_eq!(
            result,
            Err(ProtocolError::Signature(expected)),
            "{name}: sigB verification"
        );
        // Wrong-key verification also fails for every tampered/malformed vector.
        assert!(verify_sig_b(&response, &keys.requester_vk).is_err());
    }
}

#[test]
fn watch_only_tamper_vector() {
    let keys = test_keys();
    let root = load_json("watch-only-tampered.json");
    let descriptor: WatchOnlyDescriptor =
        serde_json::from_value(root["descriptor"].clone()).unwrap();
    validate_watch_only_shape(&descriptor).unwrap();
    let expected = signature_error_from_str(root["expected"].as_str().unwrap());
    assert_eq!(
        verify_watch_only(&descriptor, &keys.signer_vk),
        Err(ProtocolError::Signature(expected))
    );
}
