//! Protocol data types matching `signer/docs/protocol/*.schema.json`.
//!
//! The types derive `Serialize`/`Deserialize` for the JSON form and use
//! `deny_unknown_fields` wherever the schema sets `additionalProperties: false`.
//! The wire form is produced by the `wire` module, which converts these values
//! to deterministic CBOR.

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::ReasonCode;

/// JSON object map used by the loose, schema-defined `object` payloads.
pub type JsonObject = serde_json::Map<String, JsonValue>;

/// `kind` values from the request/response schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Transaction,
    TypedData,
    Message,
}

/// `source.type` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    Viewer,
    Dapp,
    System,
}

/// `messageFormat` values for `kind = message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageFormat {
    Utf8,
    Hex,
}

/// Response status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Signed,
    Rejected,
}

/// Loose JSON-compatible object with text keys, used for `tx`.
/// The schema leaves the transaction body open; numeric values must be CBOR
/// integers (floating-point numbers are rejected when encoding).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TxValue(pub JsonObject);

impl TxValue {
    /// Borrow the underlying object.
    pub fn as_object(&self) -> &JsonObject {
        &self.0
    }

    /// Look up a field in the transaction object.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.0.get(key)
    }
}

impl From<JsonObject> for TxValue {
    fn from(map: JsonObject) -> Self {
        TxValue(map)
    }
}

/// Loose JSON-compatible object with text keys, used for `typedData`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TypedData(pub JsonObject);

impl TypedData {
    /// Borrow the underlying object.
    pub fn as_object(&self) -> &JsonObject {
        &self.0
    }

    /// Look up a field in the typed-data object.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.0.get(key)
    }
}

impl From<JsonObject> for TypedData {
    fn from(map: JsonObject) -> Self {
        TypedData(map)
    }
}

/// Loose JSON-compatible object with text keys, used for the untrusted
/// `viewerSummary`. Only `action`, `to`, and `value` participate in the
/// comparison hook; all other keys are ignored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ViewerSummary(pub JsonObject);

impl ViewerSummary {
    /// Borrow the underlying object.
    pub fn as_object(&self) -> &JsonObject {
        &self.0
    }

    /// Look up any summary field.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.0.get(key)
    }

    /// `action` if it is a JSON string.
    pub fn action(&self) -> Option<&str> {
        self.0.get("action").and_then(JsonValue::as_str)
    }

    /// `to` if it is a JSON string.
    pub fn to(&self) -> Option<&str> {
        self.0.get("to").and_then(JsonValue::as_str)
    }

    /// `value` if it is a JSON string.
    pub fn value(&self) -> Option<&str> {
        self.0.get("value").and_then(JsonValue::as_str)
    }

    /// Compare every present field among `action`, `to`, and `value` against
    /// the independently decoded transaction summary. A present but unmatched
    /// field (including a non-string JSON value) is `SUMMARY_MISMATCH`.
    pub fn compare(&self, decoded: &DecodedTxSummary) -> Result<(), ReasonCode> {
        if let Some(value) = self.0.get("action") {
            let Some(text) = value.as_str() else {
                return Err(ReasonCode::SummaryMismatch);
            };
            if decoded.action.as_deref() != Some(text) {
                return Err(ReasonCode::SummaryMismatch);
            }
        }
        if let Some(value) = self.0.get("to") {
            let Some(text) = value.as_str() else {
                return Err(ReasonCode::SummaryMismatch);
            };
            let Some(actual) = decoded.to.as_deref() else {
                return Err(ReasonCode::SummaryMismatch);
            };
            if !actual.eq_ignore_ascii_case(text) {
                return Err(ReasonCode::SummaryMismatch);
            }
        }
        if let Some(value) = self.0.get("value") {
            let Some(text) = value.as_str() else {
                return Err(ReasonCode::SummaryMismatch);
            };
            if decoded.value.as_deref() != Some(text) {
                return Err(ReasonCode::SummaryMismatch);
            }
        }
        Ok(())
    }
}

impl From<JsonObject> for ViewerSummary {
    fn from(map: JsonObject) -> Self {
        ViewerSummary(map)
    }
}

/// Independently decoded transaction fields, produced by the signer's own
/// decoder (not by `viewerSummary`). `viewerSummary` is only compared against
/// these values and is never used as a signing basis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedTxSummary {
    /// Human-readable action as independently derived by the signer.
    pub action: Option<String>,
    /// Destination address as independently derived by the signer.
    pub to: Option<String>,
    /// Display value string as independently derived by the signer.
    pub value: Option<String>,
}

/// `account` object (also the watch-only account item).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub index: u64,
    pub path: String,
    pub address: String,
}

/// `source` object. For `type = dapp`, `origin` and `method` are required by
/// validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    #[serde(rename = "type")]
    pub source_type: SourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

/// Signed request from Phone A to Phone B (`sign-request-v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignRequest {
    pub v: u64,
    pub request_id: String,
    pub wallet_id: String,
    pub account: Account,
    pub chain_id: u64,
    pub created_at: u64,
    pub expires_at: u64,
    pub kind: Kind,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<TxValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_data: Option<TypedData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_format: Option<MessageFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewer_summary: Option<ViewerSummary>,
    pub sig_a: String,
}

/// Successful result payload inside a `signed` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResultPayload {
    pub kind: Kind,
    pub signer_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_tx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Optional YubiKey PIV 9C attestation carried by a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct YubikeyAttestation {
    #[serde(rename = "type")]
    pub attestation_type: String,
    pub digest: String,
    pub signature: String,
}

/// Signed response from Phone B to Phone A (`sign-response-v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignResponse {
    pub v: u64,
    pub request_id: String,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResultPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yubikey_attestation: Option<YubikeyAttestation>,
    pub sig_b: String,
}

/// Watch-only account descriptor exported by Phone B (`watch-only-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WatchOnlyDescriptor {
    pub v: u64,
    pub wallet_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub accounts: Vec<Account>,
    pub chains: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xpub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    pub sig_b: String,
}
