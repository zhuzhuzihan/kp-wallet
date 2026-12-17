//! Deterministic CBOR (RFC 8949 core deterministic encoding) with a strict decoder.
//!
//! Only the subset needed by the wallet wire formats is supported:
//! unsigned/negative integers, byte strings, text strings, arrays, maps, booleans and null.
//! Tags, floats, indefinite lengths and other simple values are rejected.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt;

/// Maximum encoded size, in bytes, of any single CBOR item (including its header).
pub const MAX_ITEM_BYTES: usize = 131_072;

/// Maximum container nesting depth. The root item sits at depth 0; each container
/// element is parsed at `depth + 1`. Depth greater than this limit is rejected.
pub const MAX_DEPTH: usize = 32;

/// A CBOR data item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1. Must be a strictly negative `i64`; encodes argument `-1 - i`.
    Negative(i64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3. Always valid UTF-8 by construction.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, as an ordered list of key/value pairs.
    Map(Vec<(Value, Value)>),
    /// Major type 7, simple values 20 (`false`) and 21 (`true`).
    Bool(bool),
    /// Major type 7, simple value 22 (`null`).
    Null,
}

/// Error returned by [`encode`] and [`decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    message: String,
}

impl Error {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

fn simple_error() -> Error {
    Error::new("simple values other than false/true/null are not allowed")
}

/// RFC 8949 §4.2.1 core deterministic map key order: bytewise lexicographic
/// comparison of the deterministically encoded keys.
fn key_order(a: &[u8], b: &[u8]) -> Ordering {
    a.cmp(b)
}

/// Encode a [`Value`] into deterministic CBOR.
///
/// Rules applied:
/// - shortest-form integer and length arguments, definite lengths only;
/// - map keys encoded first, sorted bytewise lexicographically (RFC 8949 §4.2.1 core deterministic);
/// - duplicate map keys are rejected;
/// - nesting depth greater than [`MAX_DEPTH`] is rejected;
/// - any single encoded item larger than [`MAX_ITEM_BYTES`] is rejected.
pub fn encode(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_item(&mut out, value, 0)?;
    Ok(out)
}

fn encode_item(out: &mut Vec<u8>, value: &Value, depth: usize) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::new(format!(
            "nesting depth exceeds limit of {}",
            MAX_DEPTH
        )));
    }
    let start = out.len();
    match value {
        Value::Unsigned(n) => encode_head(out, 0, *n),
        Value::Negative(i) => {
            if *i >= 0 {
                return Err(Error::new("negative integer must be strictly negative"));
            }
            let arg = (-1i128 - (*i as i128)) as u64;
            encode_head(out, 1, arg);
        }
        Value::Bytes(bytes) => {
            if bytes.len() > MAX_ITEM_BYTES {
                return Err(Error::new(format!(
                    "byte string length exceeds {} bytes",
                    MAX_ITEM_BYTES
                )));
            }
            encode_head(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            let encoded = text.as_bytes();
            if encoded.len() > MAX_ITEM_BYTES {
                return Err(Error::new(format!(
                    "text string length exceeds {} bytes",
                    MAX_ITEM_BYTES
                )));
            }
            encode_head(out, 3, encoded.len() as u64);
            out.extend_from_slice(encoded);
        }
        Value::Array(items) => {
            encode_head(out, 4, items.len() as u64);
            for item in items {
                encode_item(out, item, depth + 1)?;
            }
        }
        Value::Map(pairs) => {
            let mut encoded_keys: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(pairs.len());
            for (key, val) in pairs {
                let mut key_bytes = Vec::new();
                encode_item(&mut key_bytes, key, depth + 1)?;
                encoded_keys.push((key_bytes, val));
            }
            encoded_keys.sort_by(|a, b| key_order(&a.0, &b.0));
            for pair in encoded_keys.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::new("duplicate map key"));
                }
            }
            encode_head(out, 5, pairs.len() as u64);
            for (key_bytes, val) in &encoded_keys {
                out.extend_from_slice(key_bytes);
                encode_item(out, val, depth + 1)?;
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
    if out.len() - start > MAX_ITEM_BYTES {
        return Err(Error::new(format!(
            "encoded item exceeds {} bytes",
            MAX_ITEM_BYTES
        )));
    }
    Ok(())
}

fn encode_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | arg as u8);
    } else if arg <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decode a single deterministic CBOR item from `bytes`.
///
/// The decoder is strict: it rejects empty input, trailing bytes, indefinite lengths,
/// tags, floats and simple values other than `false`/`true`/`null`, duplicate or
/// non-canonically ordered map keys, non-minimal integer/length encodings, nesting
/// deeper than [`MAX_DEPTH`], any single item larger than [`MAX_ITEM_BYTES`],
/// truncated input, negative integers outside `i64`, and invalid UTF-8.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.is_empty() {
        return Err(Error::new("unexpected end of input"));
    }
    let mut reader = Reader::new(bytes);
    let value = reader.read_item(0)?;
    if reader.pos != bytes.len() {
        return Err(Error::new("trailing bytes after CBOR item"));
    }
    Ok(value)
}

struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }

    fn read_byte(&mut self) -> Result<u8, Error> {
        if self.pos >= self.input.len() {
            return Err(Error::new("unexpected end of input"));
        }
        let byte = self.input[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let input = self.input;
        if len > input.len() - self.pos {
            return Err(Error::new("unexpected end of input"));
        }
        let slice = &input[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    /// Read the unsigned argument for an initial byte, enforcing shortest-form encoding.
    fn read_arg(&mut self, ai: u8) -> Result<u64, Error> {
        match ai {
            0..=23 => Ok(ai as u64),
            24 => {
                let value = self.read_byte()? as u64;
                if value < 24 {
                    return Err(Error::new("non-minimal integer or length encoding"));
                }
                Ok(value)
            }
            25 => {
                let bytes = self.read_slice(2)?;
                let value = u16::from_be_bytes([bytes[0], bytes[1]]) as u64;
                if value <= u8::MAX as u64 {
                    return Err(Error::new("non-minimal integer or length encoding"));
                }
                Ok(value)
            }
            26 => {
                let bytes = self.read_slice(4)?;
                let value = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
                if value <= u16::MAX as u64 {
                    return Err(Error::new("non-minimal integer or length encoding"));
                }
                Ok(value)
            }
            27 => {
                let bytes = self.read_slice(8)?;
                let value = u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                if value <= u32::MAX as u64 {
                    return Err(Error::new("non-minimal integer or length encoding"));
                }
                Ok(value)
            }
            28..=30 => Err(Error::new("reserved additional information value")),
            31 => Err(Error::new("indefinite-length or break item is not allowed")),
            _ => Err(Error::new("invalid additional information")),
        }
    }

    fn read_item(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::new(format!(
                "nesting depth exceeds limit of {}",
                MAX_DEPTH
            )));
        }
        let start = self.pos;
        let head = self.read_byte()?;
        let major = head >> 5;
        let ai = head & 0x1f;
        let value = match major {
            0 => Value::Unsigned(self.read_arg(ai)?),
            1 => {
                let arg = self.read_arg(ai)?;
                let value = -1i128 - arg as i128;
                let min = i64::MIN as i128;
                let max = i64::MAX as i128;
                if !(min..=max).contains(&value) {
                    return Err(Error::new("negative integer out of i64 range"));
                }
                Value::Negative(value as i64)
            }
            2 => {
                let len = self.read_arg(ai)?;
                if len > MAX_ITEM_BYTES as u64 {
                    return Err(Error::new(format!(
                        "byte string length exceeds {} bytes",
                        MAX_ITEM_BYTES
                    )));
                }
                let data = self.read_slice(len as usize)?;
                Value::Bytes(data.to_vec())
            }
            3 => {
                let len = self.read_arg(ai)?;
                if len > MAX_ITEM_BYTES as u64 {
                    return Err(Error::new(format!(
                        "text string length exceeds {} bytes",
                        MAX_ITEM_BYTES
                    )));
                }
                let data = self.read_slice(len as usize)?;
                let text = std::str::from_utf8(data)
                    .map_err(|_| Error::new("text string is not valid UTF-8"))?;
                Value::Text(text.to_owned())
            }
            4 => {
                let len = self.read_arg(ai)?;
                if len > self.remaining() as u64 {
                    return Err(Error::new("unexpected end of input"));
                }
                let count = len as usize;
                // Bound pre-allocation: declared length is attacker-controlled and
                // may far exceed the number of items that actually decode.
                let mut items = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    items.push(self.read_item(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let len = self.read_arg(ai)?;
                if len > (self.remaining() / 2) as u64 {
                    return Err(Error::new("unexpected end of input"));
                }
                let count = len as usize;
                let input = self.input;
                let mut pairs = Vec::with_capacity(count.min(256));
                let mut prev_key: Option<&'a [u8]> = None;
                for _ in 0..count {
                    let key_start = self.pos;
                    let key = self.read_item(depth + 1)?;
                    let key_end = self.pos;
                    let key_bytes = &input[key_start..key_end];
                    if let Some(prev) = prev_key {
                        match key_order(prev, key_bytes) {
                            Ordering::Less => {}
                            Ordering::Equal => return Err(Error::new("duplicate map key")),
                            Ordering::Greater => {
                                return Err(Error::new("map keys are not in canonical order"))
                            }
                        }
                    }
                    prev_key = Some(key_bytes);
                    let val = self.read_item(depth + 1)?;
                    pairs.push((key, val));
                }
                Value::Map(pairs)
            }
            6 => return Err(Error::new("CBOR tags are not allowed")),
            7 => match ai {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                24 => return Err(simple_error()),
                25..=27 => return Err(Error::new("floating-point values are not allowed")),
                28..=30 => return Err(Error::new("reserved simple/float encoding")),
                31 => return Err(Error::new("break code is not allowed")),
                _ => return Err(simple_error()),
            },
            _ => unreachable!("major type is a 3-bit value"),
        };
        if self.pos - start > MAX_ITEM_BYTES {
            return Err(Error::new(format!(
                "CBOR item exceeds {} bytes",
                MAX_ITEM_BYTES
            )));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(value: &Value) -> Vec<u8> {
        encode(value).expect("encode")
    }

    fn roundtrip(value: Value) {
        let bytes = enc(&value);
        let decoded = decode(&bytes).expect("decode");
        // Decoded maps are in canonical key order; compare canonical encodings
        // so intentionally unsorted input maps are normalized before compare.
        assert_eq!(enc(&decoded), bytes);
        assert_eq!(decoded, decode(&bytes).expect("decode is deterministic"));
    }

    #[test]
    fn constants_match_contract() {
        assert_eq!(MAX_ITEM_BYTES, 131_072);
        assert_eq!(MAX_DEPTH, 32);
    }

    #[test]
    fn canonical_map_key_order_rfc8949_bytewise() {
        let ab = Value::Map(vec![
            (Value::Text("a".to_string()), Value::Unsigned(1)),
            (Value::Text("bb".to_string()), Value::Unsigned(2)),
        ]);
        let ba = Value::Map(vec![
            (Value::Text("bb".to_string()), Value::Unsigned(2)),
            (Value::Text("a".to_string()), Value::Unsigned(1)),
        ]);
        let expected = vec![0xa2, 0x61, b'a', 0x01, 0x62, b'b', b'b', 0x02];
        assert_eq!(enc(&ab), expected);
        assert_eq!(enc(&ba), expected);

        // 10 -> 0x0a (1 byte); 100 -> 0x18 0x64 (2 bytes); "z" -> 0x61 0x7a (2 bytes).
        // Length sorts first, then bytewise: 0x18 < 0x61 so 100 comes before "z".
        let mixed = Value::Map(vec![
            (Value::Text("z".to_string()), Value::Unsigned(1)),
            (Value::Unsigned(100), Value::Unsigned(3)),
            (Value::Unsigned(10), Value::Unsigned(2)),
        ]);
        let expected = vec![0xa3, 0x0a, 0x02, 0x18, 0x64, 0x03, 0x61, b'z', 0x01];
        assert_eq!(enc(&mixed), expected);
        roundtrip(mixed);

        // RFC 8949 §4.2.1: bytewise order of encoded keys. 24 -> 0x18 0x18,
        // false -> 0xf4: 0x18 must come before 0xf4 (length-first would differ).
        let mixed_types = Value::Map(vec![
            (Value::Bool(false), Value::Unsigned(1)),
            (Value::Unsigned(24), Value::Unsigned(2)),
        ]);
        assert_eq!(enc(&mixed_types), vec![0xa2, 0x18, 0x18, 0x02, 0xf4, 0x01]);
        // The previous length-first order must be rejected by the strict decoder.
        assert!(decode(&[0xa2, 0xf4, 0x01, 0x18, 0x18, 0x02]).is_err());
    }

    #[test]
    fn encode_rejects_duplicate_and_invalid_map_keys() {
        let dup = Value::Map(vec![
            (Value::Text("a".to_string()), Value::Unsigned(1)),
            (Value::Text("a".to_string()), Value::Unsigned(2)),
        ]);
        assert!(encode(&dup).is_err());

        let dup_array_keys = Value::Map(vec![
            (Value::Array(vec![Value::Unsigned(1)]), Value::Bool(true)),
            (Value::Array(vec![Value::Unsigned(1)]), Value::Bool(false)),
        ]);
        assert!(encode(&dup_array_keys).is_err());
    }

    #[test]
    fn unsigned_integer_boundaries() {
        assert_eq!(enc(&Value::Unsigned(0)), vec![0x00]);
        assert_eq!(enc(&Value::Unsigned(23)), vec![0x17]);
        assert_eq!(enc(&Value::Unsigned(24)), vec![0x18, 0x18]);
        assert_eq!(enc(&Value::Unsigned(255)), vec![0x18, 0xff]);
        assert_eq!(enc(&Value::Unsigned(256)), vec![0x19, 0x01, 0x00]);
        assert_eq!(enc(&Value::Unsigned(65_535)), vec![0x19, 0xff, 0xff]);
        assert_eq!(
            enc(&Value::Unsigned(65_536)),
            vec![0x1a, 0x00, 0x01, 0x00, 0x00]
        );
        assert_eq!(
            enc(&Value::Unsigned(u32::MAX as u64)),
            vec![0x1a, 0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            enc(&Value::Unsigned(u32::MAX as u64 + 1)),
            vec![0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            enc(&Value::Unsigned(u64::MAX)),
            vec![0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );

        roundtrip(Value::Unsigned(0));
        roundtrip(Value::Unsigned(1));
        roundtrip(Value::Unsigned(23));
        roundtrip(Value::Unsigned(24));
        roundtrip(Value::Unsigned(255));
        roundtrip(Value::Unsigned(256));
        roundtrip(Value::Unsigned(65_535));
        roundtrip(Value::Unsigned(65_536));
        roundtrip(Value::Unsigned(u32::MAX as u64));
        roundtrip(Value::Unsigned(u32::MAX as u64 + 1));
        roundtrip(Value::Unsigned(u64::MAX));
    }

    #[test]
    fn negative_integer_boundaries() {
        assert_eq!(enc(&Value::Negative(-1)), vec![0x20]);
        assert_eq!(enc(&Value::Negative(-24)), vec![0x37]);
        assert_eq!(enc(&Value::Negative(-25)), vec![0x38, 0x18]);
        assert_eq!(enc(&Value::Negative(-256)), vec![0x38, 0xff]);
        assert_eq!(enc(&Value::Negative(-257)), vec![0x39, 0x01, 0x00]);
        assert_eq!(enc(&Value::Negative(-65_536)), vec![0x39, 0xff, 0xff]);
        assert_eq!(
            enc(&Value::Negative(-65_537)),
            vec![0x3a, 0x00, 0x01, 0x00, 0x00]
        );
        assert_eq!(
            enc(&Value::Negative(-i64::MAX)),
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]
        );
        assert_eq!(
            enc(&Value::Negative(i64::MIN)),
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );

        roundtrip(Value::Negative(-1));
        roundtrip(Value::Negative(-2));
        roundtrip(Value::Negative(-24));
        roundtrip(Value::Negative(-25));
        roundtrip(Value::Negative(-256));
        roundtrip(Value::Negative(-257));
        roundtrip(Value::Negative(-65_536));
        roundtrip(Value::Negative(-65_537));
        roundtrip(Value::Negative(-(u32::MAX as i64)));
        roundtrip(Value::Negative(-(u32::MAX as i64) - 1));
        roundtrip(Value::Negative(-i64::MAX));
        roundtrip(Value::Negative(i64::MIN));

        // -1 - i encoding: -25 => argument 24 => 0x38 0x18.
        assert_eq!(decode(&[0x38, 0x18]), Ok(Value::Negative(-25)));
        assert_eq!(
            decode(&[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Ok(Value::Negative(i64::MIN))
        );
    }

    #[test]
    fn encode_rejects_non_negative_negative_variant() {
        assert!(encode(&Value::Negative(0)).is_err());
        assert!(encode(&Value::Negative(1)).is_err());
        assert!(encode(&Value::Negative(i64::MAX)).is_err());
    }

    #[test]
    fn bytes_and_text_length_boundaries() {
        assert_eq!(enc(&Value::Bytes(Vec::new())), vec![0x40]);
        assert_eq!(enc(&Value::Text(String::new())), vec![0x60]);

        let b23 = vec![0xab; 23];
        let mut e23 = vec![0x57];
        e23.extend_from_slice(&b23);
        assert_eq!(enc(&Value::Bytes(b23.clone())), e23);
        roundtrip(Value::Bytes(b23));

        let b24 = vec![0xcd; 24];
        let mut e24 = vec![0x58, 0x18];
        e24.extend_from_slice(&b24);
        assert_eq!(enc(&Value::Bytes(b24.clone())), e24);
        roundtrip(Value::Bytes(b24));

        let b256 = vec![0x11; 256];
        let mut e256 = vec![0x59, 0x01, 0x00];
        e256.extend_from_slice(&b256);
        assert_eq!(enc(&Value::Bytes(b256.clone())), e256);
        roundtrip(Value::Bytes(b256));

        let t23 = "a".repeat(23);
        let mut et23 = vec![0x77];
        et23.extend_from_slice(t23.as_bytes());
        assert_eq!(enc(&Value::Text(t23.clone())), et23);
        roundtrip(Value::Text(t23));

        let t24 = "b".repeat(24);
        let mut et24 = vec![0x78, 0x18];
        et24.extend_from_slice(t24.as_bytes());
        assert_eq!(enc(&Value::Text(t24.clone())), et24);
        roundtrip(Value::Text(t24));

        let t256 = "c".repeat(256);
        let mut et256 = vec![0x79, 0x01, 0x00];
        et256.extend_from_slice(t256.as_bytes());
        assert_eq!(enc(&Value::Text(t256.clone())), et256);
        roundtrip(Value::Text(t256));

        // Multi-byte UTF-8 length is measured in bytes, not characters.
        let t_utf8 = "钱包".to_string();
        let mut expected = vec![0x66];
        expected.extend_from_slice(t_utf8.as_bytes());
        assert_eq!(enc(&Value::Text(t_utf8.clone())), expected);
        roundtrip(Value::Text(t_utf8));
    }

    #[test]
    fn bool_and_null_encoding() {
        assert_eq!(enc(&Value::Bool(false)), vec![0xf4]);
        assert_eq!(enc(&Value::Bool(true)), vec![0xf5]);
        assert_eq!(enc(&Value::Null), vec![0xf6]);
        roundtrip(Value::Bool(false));
        roundtrip(Value::Bool(true));
        roundtrip(Value::Null);
    }

    #[test]
    fn nested_roundtrip_and_determinism() {
        let inner = Value::Map(vec![(
            Value::Unsigned(7),
            Value::Text("nested".to_string()),
        )]);

        let small = Value::Array(vec![Value::Negative(-25)]);
        let arr = Value::Array(vec![
            Value::Bool(true),
            Value::Bool(false),
            Value::Null,
            small,
        ]);
        let key = Value::Array(vec![Value::Unsigned(1), Value::Unsigned(2)]);

        // Pairs are listed in RFC 8949 §4.2.1 bytewise key order: "u", "arr",
        // "neg", "text", "bytes", [1, 2].
        let value = Value::Map(vec![
            (Value::Text("u".to_string()), Value::Unsigned(u64::MAX)),
            (Value::Text("arr".to_string()), arr),
            (Value::Text("neg".to_string()), Value::Negative(i64::MIN)),
            (
                Value::Text("text".to_string()),
                Value::Text("钱包₿".to_string()),
            ),
            (
                Value::Text("bytes".to_string()),
                Value::Bytes(vec![0x00, 0x01, 0xfe, 0xff]),
            ),
            (key, inner),
        ]);
        let encoded = enc(&value);
        let decoded = decode(&encoded).expect("decode");
        assert_eq!(decoded, value);
        assert_eq!(enc(&decoded), encoded);

        roundtrip(Value::Array(Vec::new()));
        roundtrip(Value::Map(Vec::new()));
    }

    #[test]
    fn rejects_empty_and_trailing_bytes() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0x00, 0x00]).is_err());
        assert!(decode(&[0x01, 0x02]).is_err());
        assert!(decode(&[0xf6, 0x01]).is_err());
    }

    #[test]
    fn rejects_indefinite_lengths() {
        assert!(decode(&[0x9f, 0xff]).is_err());
        assert!(decode(&[0xbf, 0xff]).is_err());
        assert!(decode(&[0x5f, 0x42, 0x01, 0x02, 0xff]).is_err());
        assert!(decode(&[0x7f, 0x62, b'h', b'i', 0xff]).is_err());
        assert!(decode(&[0x1f]).is_err());
        assert!(decode(&[0x3f]).is_err());
    }

    #[test]
    fn rejects_tags() {
        assert!(decode(&[0xc0, 0x00]).is_err());
        assert!(decode(&[0xd8, 0x18, 0x41, 0x00]).is_err());
        let tag64 = [0xdb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
        assert!(decode(&tag64).is_err());
    }

    #[test]
    fn rejects_floats_and_unsupported_simple_values() {
        assert!(decode(&[0xf9, 0x3c, 0x00]).is_err());
        assert!(decode(&[0xfa, 0x3f, 0x80, 0x00, 0x00]).is_err());
        let f64_one = [0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(decode(&f64_one).is_err());
        assert!(decode(&[0xf8, 0x20]).is_err());
        assert!(decode(&[0xf7]).is_err());
        assert!(decode(&[0xff]).is_err());
        assert!(decode(&[0xe0]).is_err());
        assert!(decode(&[0xfc]).is_err());
    }

    #[test]
    fn rejects_duplicate_and_out_of_order_map_keys() {
        assert!(decode(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err());
        assert!(decode(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]).is_err());
        assert!(decode(&[0xa2, 0x18, 0x64, 0x02, 0x0a, 0x01]).is_err());
        assert!(decode(&[0xa1, 0x00, 0x01, 0x00, 0x02]).is_err());
        assert!(decode(&[0xa2, 0x61, b'a', 0x02, 0x61, b'b', 0x01]).is_ok());
        assert!(decode(&[0xa2, 0x0a, 0x01, 0x18, 0x64, 0x02]).is_ok());
    }

    #[test]
    fn rejects_non_minimal_integer_and_length_encodings() {
        assert!(decode(&[0x18, 0x17]).is_err());
        assert!(decode(&[0x18, 0x00]).is_err());
        assert!(decode(&[0x19, 0x00, 0xff]).is_err());
        assert!(decode(&[0x1a, 0x00, 0x00, 0xff, 0xff]).is_err());
        assert!(decode(&[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode(&[0x38, 0x17]).is_err());
        assert!(decode(&[0x58, 0x01, 0xaa]).is_err());
        assert!(decode(&[0x78, 0x01, b'a']).is_err());
        assert!(decode(&[0x98, 0x01, 0x00]).is_err());
        assert!(decode(&[0xb8, 0x01, 0x61, b'a', 0x00]).is_err());
        assert!(decode(&[0x59, 0x00, 0x18]).is_err());
        assert!(decode(&[0x1c]).is_err());
        assert!(decode(&[0x1d]).is_err());
        assert!(decode(&[0x1e]).is_err());
    }

    #[test]
    fn rejects_truncated_input() {
        assert!(decode(&[0x18]).is_err());
        assert!(decode(&[0x19, 0x01]).is_err());
        assert!(decode(&[0x1a, 0x00, 0x01, 0x00]).is_err());
        assert!(decode(&[0x1b, 0x01, 0x02, 0x03, 0x04]).is_err());
        assert!(decode(&[0x43, 0x01, 0x02]).is_err());
        assert!(decode(&[0x82, 0x01]).is_err());
        assert!(decode(&[0x61]).is_err());
        assert!(decode(&[0xa1, 0x61, 0x61]).is_err());
        assert!(decode(&[0x99, 0x01, 0x00]).is_err());
    }

    #[test]
    fn rejects_invalid_utf8_text() {
        assert!(decode(&[0x61, 0xff]).is_err());
        assert!(decode(&[0x62, 0xc3, 0x28]).is_err());
        assert!(decode(&[0x63, 0xed, 0xa0, 0x80]).is_err());
    }

    #[test]
    fn rejects_negative_integer_outside_i64() {
        assert!(decode(&[0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
        assert!(decode(&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn depth_limit_encode_and_decode() {
        let mut ok_bytes = vec![0x81; MAX_DEPTH];
        ok_bytes.push(0x00);
        let decoded = decode(&ok_bytes).expect("depth 32 accepted");
        assert!(encode(&decoded).is_ok());

        let mut deep_bytes = vec![0x81; MAX_DEPTH + 1];
        deep_bytes.push(0x00);
        assert!(decode(&deep_bytes).is_err());

        let mut ok_value = Value::Null;
        for _ in 0..MAX_DEPTH {
            ok_value = Value::Array(vec![ok_value]);
        }
        assert!(encode(&ok_value).is_ok());

        let mut deep_value = Value::Null;
        for _ in 0..=MAX_DEPTH {
            deep_value = Value::Array(vec![deep_value]);
        }
        assert!(encode(&deep_value).is_err());

        let mut deep_map = Value::Null;
        for _ in 0..=MAX_DEPTH {
            deep_map = Value::Map(vec![(Value::Unsigned(0), deep_map)]);
        }
        assert!(encode(&deep_map).is_err());
    }

    #[test]
    fn item_size_limit_encode() {
        // 131067 payload bytes + 5-byte header (0x5a + u32) = 131072 accepted.
        let max_bytes = Value::Bytes(vec![0u8; MAX_ITEM_BYTES - 5]);
        let encoded = encode(&max_bytes).expect("boundary bytes accepted");
        assert_eq!(encoded.len(), MAX_ITEM_BYTES);
        assert_eq!(decode(&encoded), Ok(max_bytes));

        assert!(encode(&Value::Bytes(vec![0u8; MAX_ITEM_BYTES - 4])).is_err());
        assert!(encode(&Value::Bytes(vec![0u8; MAX_ITEM_BYTES])).is_err());
        assert!(encode(&Value::Bytes(vec![0u8; MAX_ITEM_BYTES + 1])).is_err());
        assert!(encode(&Value::Text("x".repeat(MAX_ITEM_BYTES - 4))).is_err());
        assert!(encode(&Value::Text("x".repeat(MAX_ITEM_BYTES))).is_err());

        let big_array = Value::Array(vec![Value::Null; MAX_ITEM_BYTES + 1]);
        assert!(encode(&big_array).is_err());
        let max_array = Value::Array(vec![Value::Null; MAX_ITEM_BYTES - 5]);
        assert!(encode(&max_array).is_ok());
    }

    #[test]
    fn item_size_limit_decode() {
        // length 131073 (> MAX_ITEM_BYTES) with 4-byte (0x5a/0x7a) header.
        assert!(decode(&[0x5a, 0x00, 0x02, 0x00, 0x01]).is_err());
        assert!(decode(&[0x7a, 0x00, 0x02, 0x00, 0x01]).is_err());
        let oversize_header = [0x5b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert!(decode(&oversize_header).is_err());

        // 131068 nulls + 5-byte header = 131073 encoded bytes: rejected.
        let mut oversized = vec![0x9a, 0x00, 0x01, 0xff, 0xfc];
        oversized.resize(5 + MAX_ITEM_BYTES, 0xf6);
        assert!(decode(&oversized).is_err());

        // 131067 nulls + 5-byte header = 131072 encoded bytes: accepted.
        let mut boundary = vec![0x9a, 0x00, 0x01, 0xff, 0xfb];
        boundary.resize(MAX_ITEM_BYTES, 0xf6);
        let decoded = decode(&boundary).expect("boundary array accepted");
        match decoded {
            Value::Array(items) => assert_eq!(items.len(), MAX_ITEM_BYTES - 5),
            other => panic!("expected array, got {:?}", other),
        }

        // 131068 nulls + 5-byte header = 131073 encoded bytes: rejected.
        let mut over_boundary = vec![0x9a, 0x00, 0x01, 0xff, 0xfc];
        over_boundary.resize(5 + MAX_ITEM_BYTES, 0xf6);
        assert!(decode(&over_boundary).is_err());
    }

    #[test]
    fn map_roundtrip_with_mixed_key_types() {
        let pairs = vec![
            (Value::Bool(false), Value::Unsigned(0)),
            (Value::Unsigned(24), Value::Unsigned(1)),
            (Value::Negative(-1), Value::Unsigned(2)),
            (Value::Bytes(vec![0xff]), Value::Unsigned(3)),
            (Value::Text("k".to_string()), Value::Unsigned(4)),
            (Value::Null, Value::Unsigned(5)),
            (Value::Array(vec![Value::Unsigned(1)]), Value::Unsigned(6)),
        ];
        let encoded = enc(&Value::Map(pairs));
        let decoded = decode(&encoded).expect("decode");
        assert_eq!(enc(&decoded), encoded);
        match &decoded {
            Value::Map(items) => assert_eq!(items.len(), 7),
            other => panic!("expected map, got {:?}", other),
        }
    }

    #[test]
    fn error_implements_std_error_and_display() {
        let err = decode(&[]).expect_err("empty input must fail");
        assert!(!err.to_string().is_empty());
        let as_std: &dyn std::error::Error = &err;
        assert!(!as_std.to_string().is_empty());
    }
}
