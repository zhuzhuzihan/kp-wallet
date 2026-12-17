//! Vector-file checks for KDF, AEAD and envelope fixtures under `tests/vectors/`.

use serde::Deserialize;
use wallet_core::aead::{self, AeadAlg, Sealed};
use wallet_core::envelope::Envelope;
use wallet_core::kdf::{self, Argon2Params, Mode};

#[derive(Deserialize)]
struct KdfVectors {
    argon2id: Vec<Argon2Vector>,
    hkdf_sha256: Vec<HkdfVector>,
    kek: Vec<KekVector>,
}

#[derive(Deserialize)]
struct Argon2Vector {
    name: String,
    pin: String,
    salt_hex: String,
    m: u32,
    t: u32,
    p: u32,
    output_hex: String,
}

#[derive(Deserialize)]
struct HkdfVector {
    name: String,
    ikm_hex: String,
    salt_hex: String,
    info_hex: String,
    length: usize,
    okm_hex: String,
}

#[derive(Deserialize)]
struct KekVector {
    name: String,
    mode: String,
    k_tee_hex: Option<String>,
    k_hw_hex: Option<String>,
    k_pin_hex: String,
    salt_kek_hex: String,
    kek_hex: String,
}

#[derive(Deserialize)]
struct AeadVectors {
    aes_256_gcm: Vec<AeadVector>,
    xchacha20poly1305: Vec<AeadVector>,
}

#[derive(Deserialize)]
struct AeadVector {
    name: String,
    key_hex: String,
    nonce_hex: String,
    aad_hex: String,
    plaintext_hex: String,
    ciphertext_hex: String,
    tag_hex: String,
}

#[derive(Deserialize)]
struct EnvelopeVector {
    name: String,
    pin: String,
    k_tee_hex: String,
    k_hw_hex: String,
    seed_hex: String,
    passphrase_utf8: String,
    aad_hex: String,
    envelope: Envelope,
}

fn decode_hex(value: &str) -> Vec<u8> {
    hex::decode(value).expect("vector hex must decode")
}

fn decode_key32(value: &str) -> [u8; 32] {
    decode_hex(value)
        .try_into()
        .expect("vector key must be 32 bytes")
}

fn decode_tag16(value: &str) -> [u8; 16] {
    decode_hex(value)
        .try_into()
        .expect("vector tag must be 16 bytes")
}

fn decode_optional_key32(value: &Option<String>) -> Option<[u8; 32]> {
    value.as_deref().map(decode_key32)
}

#[test]
fn kdf_vectors_match() {
    let vectors: KdfVectors =
        serde_json::from_str(include_str!("vectors/kdf.json")).expect("kdf vector JSON");

    for vector in &vectors.argon2id {
        let params = Argon2Params::new(vector.m, vector.t, vector.p).expect("valid params");
        let output = kdf::derive_pin(&vector.pin, &decode_hex(&vector.salt_hex), params)
            .expect("argon2id derivation");
        assert_eq!(
            hex::encode(&output[..]),
            vector.output_hex,
            "argon2id vector {}",
            vector.name
        );
    }

    for vector in &vectors.hkdf_sha256 {
        let mut output = vec![0u8; vector.length];
        kdf::hkdf_sha256(
            &decode_hex(&vector.ikm_hex),
            &decode_hex(&vector.salt_hex),
            &decode_hex(&vector.info_hex),
            &mut output,
        )
        .expect("hkdf expand");
        assert_eq!(
            hex::encode(output),
            vector.okm_hex,
            "hkdf vector {}",
            vector.name
        );
    }

    for vector in &vectors.kek {
        let mode = Mode::parse(&vector.mode).expect("known mode");
        let k_tee = decode_optional_key32(&vector.k_tee_hex);
        let k_hw = decode_optional_key32(&vector.k_hw_hex);
        let k_pin = decode_key32(&vector.k_pin_hex);
        let salt_kek = decode_hex(&vector.salt_kek_hex);
        let kek = kdf::derive_kek(mode, k_tee.as_ref(), k_hw.as_ref(), &k_pin, &salt_kek)
            .expect("kek derivation");
        assert_eq!(
            hex::encode(&kek[..]),
            vector.kek_hex,
            "kek vector {}",
            vector.name
        );
    }
}

fn check_aead_vectors(alg: AeadAlg, vectors: &[AeadVector]) {
    for vector in vectors {
        let key = decode_key32(&vector.key_hex);
        let nonce = decode_hex(&vector.nonce_hex);
        let aad = decode_hex(&vector.aad_hex);
        let plaintext = decode_hex(&vector.plaintext_hex);
        let expected = Sealed {
            ciphertext: decode_hex(&vector.ciphertext_hex),
            tag: decode_tag16(&vector.tag_hex),
        };

        let sealed =
            aead::encrypt_with_nonce(alg, &key, &nonce, &aad, &plaintext).expect("aead encryption");
        assert_eq!(sealed, expected, "aead vector {}", vector.name);

        let opened = aead::decrypt(alg, &key, &nonce, &aad, &expected).expect("aead decryption");
        assert_eq!(
            &opened[..],
            plaintext.as_slice(),
            "aead vector {}",
            vector.name
        );
    }
}

#[test]
fn aead_vectors_match() {
    let vectors: AeadVectors =
        serde_json::from_str(include_str!("vectors/aead.json")).expect("aead vector JSON");
    check_aead_vectors(AeadAlg::Aes256Gcm, &vectors.aes_256_gcm);
    check_aead_vectors(AeadAlg::XChaCha20Poly1305, &vectors.xchacha20poly1305);
}

#[test]
fn envelope_vector_roundtrips() {
    let vector: EnvelopeVector =
        serde_json::from_str(include_str!("vectors/envelope.json")).expect("envelope vector JSON");
    let k_tee = decode_key32(&vector.k_tee_hex);
    let k_hw = decode_key32(&vector.k_hw_hex);

    vector
        .envelope
        .validate()
        .expect("vector envelope validates");
    assert_eq!(
        hex::encode(vector.envelope.aad().expect("aad")),
        vector.aad_hex,
        "envelope vector {}",
        vector.name
    );

    let opened = vector
        .envelope
        .unlock_seed(&vector.pin, Some(&k_tee), Some(&k_hw))
        .expect("unlock vector envelope");
    assert_eq!(hex::encode(opened.seed()), vector.seed_hex);
    assert_eq!(opened.passphrase(), Some(vector.passphrase_utf8.as_bytes()));

    let json = vector
        .envelope
        .to_json_string()
        .expect("serialize vector envelope");
    let parsed = Envelope::from_json_str(&json).expect("parse vector envelope");
    assert_eq!(parsed, vector.envelope);
    let reopened = parsed
        .unlock_seed(&vector.pin, Some(&k_tee), Some(&k_hw))
        .expect("unlock parsed envelope");
    assert_eq!(hex::encode(reopened.seed()), vector.seed_hex);
}
