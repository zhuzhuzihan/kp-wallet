//! Canonical RLP (Recursive Length Prefix) encoder for Ethereum transactions.
//!
//! Every function emits the canonical form from the Ethereum Yellow Paper:
//! shortest-form length prefixes, single bytes below `0x80` encoded as
//! themselves, and big-endian minimal integer byte strings (zero encodes as the
//! empty byte string, which is `0x80`).

/// Encode an arbitrary byte string as a canonical RLP byte-string item.
///
/// * a single byte in `0x00..=0x7f` encodes as itself;
/// * `0..=55` bytes use the `0x80 + len` prefix;
/// * `56+` bytes use `0xb7 + len_of_len` followed by the big-endian length.
pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = Vec::with_capacity(data.len() + 9);
    if data.len() <= 55 {
        out.push(0x80 + data.len() as u8);
    } else {
        let len_be = (data.len() as u64).to_be_bytes();
        let len_min = minimal_be(&len_be);
        out.push(0xb7 + len_min.len() as u8);
        out.extend_from_slice(len_min);
    }
    out.extend_from_slice(data);
    out
}

/// Encode a list from items that are already RLP-encoded.
///
/// `items` must contain complete RLP items. The payload is their bytewise
/// concatenation; the header is `0xc0 + payload_len` for payloads of at most
/// 55 bytes, otherwise `0xf7 + len_of_len` plus the big-endian payload length.
pub fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(|item| item.len()).sum();
    let mut out = Vec::with_capacity(payload_len + 9);
    if payload_len <= 55 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let len_be = (payload_len as u64).to_be_bytes();
        let len_min = minimal_be(&len_be);
        out.push(0xf7 + len_min.len() as u8);
        out.extend_from_slice(len_min);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Return the big-endian representation with leading zero bytes removed.
///
/// The zero value is represented by an empty slice.
pub fn minimal_be(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first..]
}

/// Encode an unsigned integer supplied as big-endian bytes.
///
/// Leading zero bytes are stripped before RLP byte-string encoding, so zero
/// becomes the empty string (`0x80`) and canonical integers never carry a
/// needless leading `0x00`.
pub fn encode_uint_be(bytes: &[u8]) -> Vec<u8> {
    encode_bytes(minimal_be(bytes))
}

/// Encode an unsigned 64-bit integer as a canonical RLP integer.
pub fn encode_uint_u64(value: u64) -> Vec<u8> {
    encode_uint_be(&value.to_be_bytes())
}

/// Encode an unsigned 128-bit integer as a canonical RLP integer.
pub fn encode_uint_u128(value: u128) -> Vec<u8> {
    encode_uint_be(&value.to_be_bytes())
}

/// Encode a 256-bit unsigned integer as a canonical RLP integer.
pub fn encode_uint_u256(value: &[u8; 32]) -> Vec<u8> {
    encode_uint_be(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    #[test]
    fn canonical_string_vectors() {
        // Empty string.
        assert_eq!(hex(&encode_bytes(b"")), "80");
        // Single byte below 0x80 is itself.
        assert_eq!(hex(&encode_bytes(&[0x00])), "00");
        assert_eq!(hex(&encode_bytes(&[0x0f])), "0f");
        assert_eq!(hex(&encode_bytes(&[0x7f])), "7f");
        // Single byte at/above 0x80 takes the short-string prefix.
        assert_eq!(hex(&encode_bytes(&[0x80])), "8180");
        // "dog".
        assert_eq!(hex(&encode_bytes(b"dog")), "83646f67");
        // Known RLP example: 56 bytes -> long-string header 0xb8 0x38.
        let lorem = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        assert_eq!(lorem.len(), 56);
        assert_eq!(
            hex(&encode_bytes(lorem)),
            "b8384c6f72656d20697073756d20646f6c6f722073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c6974"
        );
        // Boundary: 55 bytes stays short form; 56 bytes goes long form.
        let fifty_five = vec![0x61u8; 55];
        let enc = encode_bytes(&fifty_five);
        assert_eq!(enc[0], 0xb7);
        assert_eq!(enc.len(), 56);
        let fifty_six = vec![0x61u8; 56];
        let enc = encode_bytes(&fifty_six);
        assert_eq!(&enc[..2], &[0xb8, 0x38]);
        assert_eq!(enc.len(), 58);
        // 256 bytes needs a two-byte length: 0xb9 0x0100.
        let blob = vec![0x61u8; 256];
        let enc = encode_bytes(&blob);
        assert_eq!(&enc[..3], &[0xb9, 0x01, 0x00]);
        assert_eq!(enc.len(), 259);
        assert_eq!(minimal_be(&[0, 0, 1, 2]), &[1, 2]);
        assert_eq!(minimal_be(&[0, 0, 0]), &[] as &[u8]);
    }

    #[test]
    fn canonical_list_vectors() {
        // Empty list.
        assert_eq!(hex(&encode_list(&[])), "c0");
        // ["cat", "dog"].
        let cat = encode_bytes(b"cat");
        let dog = encode_bytes(b"dog");
        assert_eq!(hex(&encode_list(&[cat, dog])), "c88363617483646f67");
        // List of integers [1, 2, 3] via encoded integers.
        let items = vec![encode_uint_u64(1), encode_uint_u64(2), encode_uint_u64(3)];
        assert_eq!(hex(&encode_list(&items)), "c3010203");
        // Nested empty list.
        assert_eq!(hex(&encode_list(&[encode_list(&[])])), "c1c0");
        // Boundary: payload of 55 bytes stays short form; 56 bytes long form.
        let payload55: Vec<Vec<u8>> = (0..55).map(|_| vec![0x00]).collect();
        let enc = encode_list(&payload55);
        assert_eq!(enc[0], 0xf7);
        assert_eq!(enc.len(), 56);
        let payload56: Vec<Vec<u8>> = (0..56).map(|_| vec![0x00]).collect();
        let enc = encode_list(&payload56);
        assert_eq!(&enc[..2], &[0xf8, 0x38]);
        assert_eq!(enc.len(), 58);
        // Payload of 256 bytes needs a two-byte length: 0xf9 0x0100.
        let payload256: Vec<Vec<u8>> = (0..256).map(|_| vec![0x00]).collect();
        let enc = encode_list(&payload256);
        assert_eq!(&enc[..3], &[0xf9, 0x01, 0x00]);
        assert_eq!(enc.len(), 259);
    }

    #[test]
    fn canonical_uint_vectors() {
        assert_eq!(hex(&encode_uint_u64(0)), "80");
        assert_eq!(hex(&encode_uint_u64(1)), "01");
        assert_eq!(hex(&encode_uint_u64(15)), "0f");
        assert_eq!(hex(&encode_uint_u64(127)), "7f");
        assert_eq!(hex(&encode_uint_u64(128)), "8180");
        assert_eq!(hex(&encode_uint_u64(1024)), "820400");
        assert_eq!(hex(&encode_uint_u64(0xffff)), "82ffff");
        assert_eq!(hex(&encode_uint_u64(u64::MAX)), "88ffffffffffffffff");
        // 9 (nonce in the EIP-155 vector).
        assert_eq!(hex(&encode_uint_u64(9)), "09");
        // 20_000_000_000 = 0x04a817c800.
        assert_eq!(hex(&encode_uint_u128(20_000_000_000)), "8504a817c800");
        // 1_000_000_000_000_000_000 = 0x0de0b6b3a7640000.
        assert_eq!(
            hex(&encode_uint_u128(1_000_000_000_000_000_000)),
            "880de0b6b3a7640000"
        );
        // 21000 = 0x5208.
        assert_eq!(hex(&encode_uint_u64(21000)), "825208");
        // Leading zeros are stripped: 32-byte array with value 1.
        let mut word = [0u8; 32];
        word[31] = 1;
        assert_eq!(hex(&encode_uint_u256(&word)), "01");
        assert_eq!(hex(&encode_uint_u256(&[0u8; 32])), "80");
        let mut word = [0u8; 32];
        word[31] = 0x80;
        assert_eq!(hex(&encode_uint_u256(&word)), "8180");
    }

    #[test]
    fn eip155_unsigned_payload_encoding() {
        // The EIP-155 example's unsigned RLP payload:
        // 0xec098504a817c800825208943535...35 880de0b6b3a7640000 80 01 80 80
        let to = [0x35u8; 20];
        let payload = encode_list(&[
            encode_uint_u64(9),
            encode_uint_u128(20_000_000_000),
            encode_uint_u64(21000),
            encode_bytes(&to),
            encode_uint_u128(1_000_000_000_000_000_000),
            encode_bytes(b""),
            encode_uint_u64(1),
            encode_uint_u64(0),
            encode_uint_u64(0),
        ]);
        assert_eq!(
            hex(&payload),
            "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"
        );
    }
}
