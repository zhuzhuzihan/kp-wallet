//! JSON <-> deterministic CBOR bridge.
//!
//! Every protocol object is converted to its schema JSON shape and then to
//! `wallet_cbor::Value` with these rules:
//! * objects become CBOR maps with text keys (the CBOR encoder sorts them in
//!   canonical length-then-bytewise order);
//! * integers must fit `u64` or `i64`; floating-point numbers are rejected;
//! * `Option::None` fields are omitted (`skip_serializing_if`), so the wire
//!   form has no explicit `null` for absent optional fields;
//! * byte strings and non-text map keys are rejected.
//!
//! Decoding is strict: size limit, strict CBOR decode, schema-shaped `serde`
//! decode with unknown-field rejection, and a final canonical re-encoding
//! equality check against the original bytes.

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value as JsonValue;

use crate::error::ProtocolError;
use crate::types::{SignRequest, SignResponse, WatchOnlyDescriptor};
use crate::PROTOCOL_VERSION;

/// Convert a JSON value to a CBOR value. Floats and non-object maps fail.
pub(crate) fn json_to_cbor(value: &JsonValue) -> Result<wallet_cbor::Value, ProtocolError> {
    use wallet_cbor::Value as Cbor;
    match value {
        JsonValue::Null => Ok(Cbor::Null),
        JsonValue::Bool(flag) => Ok(Cbor::Bool(*flag)),
        JsonValue::Number(number) => {
            if let Some(unsigned) = number.as_u64() {
                Ok(Cbor::Unsigned(unsigned))
            } else if let Some(signed) = number.as_i64() {
                if signed >= 0 {
                    Ok(Cbor::Unsigned(signed as u64))
                } else {
                    Ok(Cbor::Negative(signed))
                }
            } else {
                Err(ProtocolError::Invalid(
                    "floating-point values are not allowed in protocol CBOR".to_owned(),
                ))
            }
        }
        JsonValue::String(text) => Ok(Cbor::Text(text.clone())),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_cbor(item)?);
            }
            Ok(Cbor::Array(out))
        }
        JsonValue::Object(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (key, item) in map {
                out.push((Cbor::Text(key.clone()), json_to_cbor(item)?));
            }
            Ok(Cbor::Map(out))
        }
    }
}

/// Convert a CBOR value back to JSON. Only text-keyed maps are accepted.
pub(crate) fn cbor_to_json(value: &wallet_cbor::Value) -> Result<JsonValue, ProtocolError> {
    use wallet_cbor::Value as Cbor;
    match value {
        Cbor::Null => Ok(JsonValue::Null),
        Cbor::Bool(flag) => Ok(JsonValue::Bool(*flag)),
        Cbor::Unsigned(unsigned) => Ok(JsonValue::Number((*unsigned).into())),
        Cbor::Negative(negative) => {
            if *negative >= 0 {
                return Err(ProtocolError::Invalid(
                    "positive integer in Negative variant".to_owned(),
                ));
            }
            Ok(JsonValue::Number((*negative).into()))
        }
        Cbor::Text(text) => Ok(JsonValue::String(text.clone())),
        Cbor::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(cbor_to_json(item)?);
            }
            Ok(JsonValue::Array(out))
        }
        Cbor::Map(pairs) => {
            let mut map = serde_json::Map::with_capacity(pairs.len());
            for (key, item) in pairs {
                let Cbor::Text(key) = key else {
                    return Err(ProtocolError::Invalid(
                        "protocol maps require text keys".to_owned(),
                    ));
                };
                map.insert(key.clone(), cbor_to_json(item)?);
            }
            Ok(JsonValue::Object(map))
        }
        Cbor::Bytes(_) => Err(ProtocolError::Invalid(
            "byte strings are not used in protocol v1".to_owned(),
        )),
    }
}

fn encode_json(value: &JsonValue, max: usize) -> Result<Vec<u8>, ProtocolError> {
    let cbor = json_to_cbor(value)?;
    let bytes = wallet_cbor::encode(&cbor)?;
    if bytes.len() > max {
        return Err(ProtocolError::TooLarge {
            max,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Serialize a protocol struct to deterministic CBOR, enforcing `max` bytes.
pub(crate) fn encode_struct<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>, ProtocolError> {
    let json =
        serde_json::to_value(value).map_err(|error| ProtocolError::Json(error.to_string()))?;
    encode_json(&json, max)
}

/// Serialize a protocol struct to deterministic CBOR with one top-level field
/// removed. Used to build the `sigA` / `sigB` preimages.
pub(crate) fn encode_without_field<T: Serialize>(
    value: &T,
    field: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let mut json =
        serde_json::to_value(value).map_err(|error| ProtocolError::Json(error.to_string()))?;
    let object = json
        .as_object_mut()
        .ok_or_else(|| ProtocolError::Invalid("protocol object is not a JSON object".to_owned()))?;
    object.remove(field);
    // The digest preimage is not itself a wire object; only the CBOR encoder's
    // per-item limits apply here.
    let cbor = json_to_cbor(&json)?;
    Ok(wallet_cbor::encode(&cbor)?)
}

/// Strict canonical decode: size limit, strict CBOR subset, schema serde
/// (unknown fields rejected), then re-encode and require byte equality.
pub(crate) fn decode_canonical<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    max: usize,
) -> Result<T, ProtocolError> {
    if bytes.len() > max {
        return Err(ProtocolError::TooLarge {
            max,
            actual: bytes.len(),
        });
    }
    let cbor = wallet_cbor::decode(bytes)?;
    let json = cbor_to_json(&cbor)?;
    let parsed: T =
        serde_json::from_value(json).map_err(|error| ProtocolError::Json(error.to_string()))?;
    let canonical = encode_struct(&parsed, max)?;
    if canonical != bytes {
        return Err(ProtocolError::NonCanonical(
            "decoded object does not re-encode to the input bytes".to_owned(),
        ));
    }
    Ok(parsed)
}

impl SignRequest {
    /// Encode this request as deterministic CBOR (limit [`crate::MAX_REQUEST_CBOR`]).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_struct(self, crate::MAX_REQUEST_CBOR)
    }

    /// Strict decode of a deterministic-CBOR request. Rejects oversize input,
    /// trailing bytes, non-canonical encodings, unknown keys, unsupported
    /// versions, and an empty `sigA`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let request: SignRequest = decode_canonical(bytes, crate::MAX_REQUEST_CBOR)?;
        if request.v != PROTOCOL_VERSION {
            return Err(ProtocolError::Invalid(format!(
                "unsupported request version {}",
                request.v
            )));
        }
        if request.sig_a.is_empty() {
            return Err(ProtocolError::Invalid("sigA is empty".to_owned()));
        }
        Ok(request)
    }
}

impl SignResponse {
    /// Encode this response as deterministic CBOR (limit [`crate::MAX_RESPONSE_CBOR`]).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_struct(self, crate::MAX_RESPONSE_CBOR)
    }

    /// Strict decode of a deterministic-CBOR response. Rejects oversize input,
    /// trailing bytes, non-canonical encodings, unknown keys, unsupported
    /// versions, and an empty `sigB`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let response: SignResponse = decode_canonical(bytes, crate::MAX_RESPONSE_CBOR)?;
        if response.v != PROTOCOL_VERSION {
            return Err(ProtocolError::Invalid(format!(
                "unsupported response version {}",
                response.v
            )));
        }
        if response.sig_b.is_empty() {
            return Err(ProtocolError::Invalid("sigB is empty".to_owned()));
        }
        Ok(response)
    }
}

impl WatchOnlyDescriptor {
    /// Encode this descriptor as deterministic CBOR (limit [`crate::MAX_WATCH_ONLY_CBOR`]).
    pub fn to_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_struct(self, crate::MAX_WATCH_ONLY_CBOR)
    }

    /// Strict decode of a deterministic-CBOR watch-only descriptor.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let descriptor: WatchOnlyDescriptor = decode_canonical(bytes, crate::MAX_WATCH_ONLY_CBOR)?;
        if descriptor.v != PROTOCOL_VERSION {
            return Err(ProtocolError::Invalid(format!(
                "unsupported watch-only version {}",
                descriptor.v
            )));
        }
        if descriptor.sig_b.is_empty() {
            return Err(ProtocolError::Invalid("sigB is empty".to_owned()));
        }
        Ok(descriptor)
    }
}
