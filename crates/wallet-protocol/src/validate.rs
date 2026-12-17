//! Validation gate, replay cache, account binding, and viewer-summary check.
//!
//! `validate_request` follows the order in `signer/docs/protocol.md` §6:
//! 1. structural schema checks (`v`, ids, patterns, basic types);
//! 2. `sigA` verification with the paired Phone A key;
//! 3. `requestId` single-use check and `createdAt` / `expiresAt` clock checks;
//! 4. `walletId` presence and derived-address binding (when the caller supplies
//!    the derived 20-byte address);
//! 5. `chainId` whitelist;
//! 6. `kind` / payload consistency and `source` / dapp method rules.
//!
//! `viewerSummary` is never trusted and is checked separately against the
//! signer's independently decoded transaction via [`check_viewer_summary`].
//!
//! Conservative interpretations:
//! * `requestId` length is capped at 128 characters in addition to the schema's
//!   minimum of 16, bounding replay-cache memory;
//! * a full replay cache fails closed (`INTERNAL_ERROR`) instead of evicting
//!   unexpired used ids;
//! * an expired/invalid-lifetime request is not recorded in the replay cache;
//! * `eth_sign` and any method outside the allowlist return `UNSUPPORTED_METHOD`;
//!   missing dApp `origin` / `method` returns `REQUEST_INVALID`;
//! * `source.method`, when present on any source type, must match the allowed
//!   method for the request kind.

use std::collections::HashMap;

use crate::crypto::verify_sig_a;
use crate::error::{ProtocolError, ReasonCode};
use crate::types::{
    DecodedTxSummary, Kind, MessageFormat, SignRequest, SignResponse, SourceType, Status,
    WatchOnlyDescriptor,
};
use crate::PROTOCOL_VERSION;

/// Minimum `requestId` length from the schemas.
pub const MIN_REQUEST_ID_LEN: usize = 16;
/// Conservative upper bound for `requestId` (bounds replay-cache memory).
pub const MAX_REQUEST_ID_LEN: usize = 128;
/// Default maximum request validity window (`expiresAt - createdAt`), seconds.
pub const DEFAULT_MAX_VALIDITY_SECS: u64 = 300;
/// Default tolerated local clock skew, seconds.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;
/// Extra replay-cache retention beyond validity plus skew, seconds.
pub const REPLAY_RETENTION_MARGIN_SECS: u64 = 60;

/// True for exactly 32 lowercase hexadecimal characters (`walletId` pattern).
pub fn is_lower_hex_32(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// True for `0x` followed by exactly 40 hexadecimal characters.
pub fn is_hex_address(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("0x") else {
        return false;
    };
    hex.len() == 40 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// True for derivation paths matching `^m(/[0-9]+'?)+$`.
pub fn is_derivation_path(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("m/") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|segment| {
        let body = segment.strip_suffix('\'').unwrap_or(segment);
        !body.is_empty() && body.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Parse a `0x`-prefixed 20-byte address into raw bytes.
pub fn parse_address(address: &str) -> Option<[u8; 20]> {
    if !is_hex_address(address) {
        return None;
    }
    let raw = hex::decode(address.strip_prefix("0x")?).ok()?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Some(out)
}

/// Structural checks that do not depend on keys, clock, chain policy, or
/// payload contents: version, ids, account patterns, and `chainId >= 1`.
pub fn validate_basic(request: &SignRequest) -> Result<(), ReasonCode> {
    if request.v != PROTOCOL_VERSION {
        return Err(ReasonCode::RequestInvalid);
    }
    if !(MIN_REQUEST_ID_LEN..=MAX_REQUEST_ID_LEN).contains(&request.request_id.len()) {
        return Err(ReasonCode::RequestInvalid);
    }
    if !is_lower_hex_32(&request.wallet_id) {
        return Err(ReasonCode::RequestInvalid);
    }
    if !is_hex_address(&request.account.address) || !is_derivation_path(&request.account.path) {
        return Err(ReasonCode::RequestInvalid);
    }
    if request.chain_id == 0 {
        return Err(ReasonCode::RequestInvalid);
    }
    Ok(())
}

/// Lifetime shape shared by structural validation and the clock check:
/// `expiresAt > createdAt` and `expiresAt - createdAt <= max_validity`.
pub fn check_lifetime_shape(request: &SignRequest, max_validity: u64) -> Result<(), ReasonCode> {
    if request.expires_at <= request.created_at {
        return Err(ReasonCode::RequestInvalid);
    }
    if request.expires_at - request.created_at > max_validity {
        return Err(ReasonCode::RequestInvalid);
    }
    Ok(())
}

/// `kind` / payload consistency, message-format rules, dApp source rules, and
/// the `tx.from` account binding check.
pub fn validate_payload_and_source(request: &SignRequest) -> Result<(), ReasonCode> {
    match request.kind {
        Kind::Transaction => {
            if request.typed_data.is_some()
                || request.message.is_some()
                || request.message_format.is_some()
            {
                return Err(ReasonCode::PayloadInvalid);
            }
            let Some(tx) = request.tx.as_ref() else {
                return Err(ReasonCode::PayloadInvalid);
            };
            if let Some(from) = tx.get("from") {
                let Some(from) = from.as_str() else {
                    return Err(ReasonCode::PayloadInvalid);
                };
                if !from.eq_ignore_ascii_case(&request.account.address) {
                    return Err(ReasonCode::AccountMismatch);
                }
            }
        }
        Kind::TypedData => {
            if request.tx.is_some() || request.message.is_some() || request.message_format.is_some()
            {
                return Err(ReasonCode::PayloadInvalid);
            }
            if request.typed_data.is_none() {
                return Err(ReasonCode::PayloadInvalid);
            }
        }
        Kind::Message => {
            if request.tx.is_some() || request.typed_data.is_some() {
                return Err(ReasonCode::PayloadInvalid);
            }
            let Some(message) = request.message.as_ref() else {
                return Err(ReasonCode::PayloadInvalid);
            };
            let Some(format) = request.message_format else {
                return Err(ReasonCode::PayloadInvalid);
            };
            if format == MessageFormat::Hex
                && (message.len() % 2 != 0 || !message.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return Err(ReasonCode::PayloadInvalid);
            }
        }
    }

    if request.source.source_type == SourceType::Dapp {
        let origin_ok = request
            .source
            .origin
            .as_deref()
            .map(|origin| {
                !origin.is_empty()
                    && !origin
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
            })
            .unwrap_or(false);
        if !origin_ok {
            return Err(ReasonCode::RequestInvalid);
        }
        if request.source.method.is_none() {
            return Err(ReasonCode::RequestInvalid);
        }
    }

    if let Some(method) = request.source.method.as_deref() {
        let expected = match request.kind {
            Kind::Transaction => "eth_sendTransaction",
            Kind::TypedData => "eth_signTypedData_v4",
            Kind::Message => "personal_sign",
        };
        let allowed = matches!(
            method,
            "eth_sendTransaction" | "eth_signTypedData_v4" | "personal_sign"
        );
        if method == "eth_sign" || !allowed || method != expected {
            return Err(ReasonCode::UnsupportedMethod);
        }
    }

    Ok(())
}

/// Full structural validation independent of keys, clock, and chain policy:
/// basic checks, lifetime shape, payload consistency, and source rules.
pub fn validate_structure(request: &SignRequest) -> Result<(), ReasonCode> {
    validate_structure_with_max_validity(request, DEFAULT_MAX_VALIDITY_SECS)
}

/// [`validate_structure`] with an explicit maximum validity window.
pub fn validate_structure_with_max_validity(
    request: &SignRequest,
    max_validity: u64,
) -> Result<(), ReasonCode> {
    validate_basic(request)?;
    check_lifetime_shape(request, max_validity)?;
    validate_payload_and_source(request)
}

/// Validate the lifetime fields against the local clock. `now` is the signer's
/// current Unix time in seconds; a request is expired when
/// `now > expiresAt + clock_skew`. A `createdAt` further than `clock_skew` in
/// the future is `REQUEST_INVALID` (local clock advisory).
pub fn check_expiry(
    request: &SignRequest,
    now: u64,
    max_validity: u64,
    clock_skew: u64,
) -> Result<(), ReasonCode> {
    check_lifetime_shape(request, max_validity)?;
    if now > request.expires_at.saturating_add(clock_skew) {
        return Err(ReasonCode::RequestExpired);
    }
    if request.created_at > now.saturating_add(clock_skew) {
        return Err(ReasonCode::RequestInvalid);
    }
    Ok(())
}

/// Check `chainId` against the signer's chain whitelist.
pub fn check_chain(chain_id: u64, whitelist: &[u64]) -> Result<(), ReasonCode> {
    if whitelist.contains(&chain_id) {
        Ok(())
    } else {
        Err(ReasonCode::UnsupportedChain)
    }
}

/// Check the request account against the derived 20-byte address. Compares
/// lowercase hexadecimal forms, so an EIP-55 mixed-case `account.address`
/// still matches.
pub fn check_account_binding(request: &SignRequest, derived: &[u8; 20]) -> Result<(), ReasonCode> {
    if !is_hex_address(&request.account.address) {
        return Err(ReasonCode::AccountMismatch);
    }
    let derived_hex = format!("0x{}", hex::encode(derived));
    if request.account.address.to_ascii_lowercase() == derived_hex {
        Ok(())
    } else {
        Err(ReasonCode::AccountMismatch)
    }
}

/// Bounded single-use `requestId` cache with TTL.
///
/// Entries are stored as `requestId -> expires_at` where `expires_at = now + ttl`.
/// Expired entries are purged lazily on every operation. When the cache is at
/// capacity after purging, new entries are refused with `INTERNAL_ERROR`
/// (fail closed) rather than evicting an unexpired used id and reopening a
/// replay window.
#[derive(Debug, Default)]
pub struct ReplayCache {
    entries: HashMap<String, u64>,
    max_entries: usize,
    default_ttl: u64,
}

impl ReplayCache {
    /// Create a cache with at most `max_entries` live ids. `max_entries == 0`
    /// is treated as 1. `default_ttl == 0` is treated as 1 second; pass a real
    /// TTL (or use [`ReplayCache::with_default_ttl`]) in production.
    pub fn new(max_entries: usize, default_ttl: u64) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            default_ttl: default_ttl.max(1),
        }
    }

    /// Cache sized for the default request validity plus clock skew and a
    /// retention margin (`300 + 30 + 60 = 390` seconds by default).
    pub fn with_default_ttl(max_entries: usize) -> Self {
        Self::new(
            max_entries,
            DEFAULT_MAX_VALIDITY_SECS + DEFAULT_CLOCK_SKEW_SECS + REPLAY_RETENTION_MARGIN_SECS,
        )
    }

    /// Drop entries whose `expires_at <= now`.
    pub fn purge(&mut self, now: u64) {
        self.entries.retain(|_, expires_at| *expires_at > now);
    }

    /// Number of live entries (expired entries may remain until `purge`).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Maximum live entries.
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Return `REQUEST_REPLAY` if `request_id` is still live. Purges expired
    /// entries first.
    pub fn check_not_used(&mut self, request_id: &str, now: u64) -> Result<(), ReasonCode> {
        self.purge(now);
        if self.entries.contains_key(request_id) {
            return Err(ReasonCode::RequestReplay);
        }
        Ok(())
    }

    /// Record `request_id` as used. `ttl == 0` uses the cache's `default_ttl`.
    /// Returns `REQUEST_REPLAY` if already live and `INTERNAL_ERROR` if the
    /// cache is full.
    pub fn record(&mut self, request_id: &str, now: u64, ttl: u64) -> Result<(), ReasonCode> {
        self.purge(now);
        if self.entries.contains_key(request_id) {
            return Err(ReasonCode::RequestReplay);
        }
        if self.entries.len() >= self.max_entries {
            return Err(ReasonCode::InternalError);
        }
        let effective_ttl = if ttl == 0 { self.default_ttl } else { ttl };
        self.entries
            .insert(request_id.to_owned(), now.saturating_add(effective_ttl));
        Ok(())
    }

    /// Check and record in one call. Returns `REQUEST_REPLAY` if already live
    /// and `INTERNAL_ERROR` if the cache is full.
    pub fn check_and_insert(
        &mut self,
        request_id: &str,
        now: u64,
        ttl: u64,
    ) -> Result<(), ReasonCode> {
        self.check_not_used(request_id, now)?;
        self.record(request_id, now, ttl)
    }
}

/// Parameters for [`validate_request`].
#[derive(Debug, Clone)]
pub struct ValidationParams<'a> {
    /// Signer's current Unix time in seconds.
    pub now: u64,
    /// Maximum allowed `expiresAt - createdAt`, seconds.
    pub max_validity: u64,
    /// Allowed local clock skew, seconds.
    pub clock_skew: u64,
    /// Chains enabled on the signer.
    pub chain_whitelist: &'a [u64],
    /// Whether `walletId` maps to a stored envelope.
    pub wallet_known: bool,
    /// Address derived by the signer for `walletId + account.path`. When
    /// `Some`, it is bound to `account.address`; production signers MUST
    /// supply it (passing `None` skips the binding check and is intended only
    /// for callers that perform the derivation check separately).
    pub derived_address: Option<[u8; 20]>,
}

impl<'a> ValidationParams<'a> {
    /// Defaults: 300 s validity, 30 s skew, wallet known, no derived address
    /// supplied yet.
    pub fn new(now: u64, chain_whitelist: &'a [u64]) -> Self {
        Self {
            now,
            max_validity: DEFAULT_MAX_VALIDITY_SECS,
            clock_skew: DEFAULT_CLOCK_SKEW_SECS,
            chain_whitelist,
            wallet_known: true,
            derived_address: None,
        }
    }

    /// Mark the `walletId` as unknown or known.
    pub fn with_wallet_known(mut self, wallet_known: bool) -> Self {
        self.wallet_known = wallet_known;
        self
    }

    /// Supply the signer-derived address for account binding.
    pub fn with_derived_address(mut self, derived_address: [u8; 20]) -> Self {
        self.derived_address = Some(derived_address);
        self
    }
}

/// Full request gate in protocol.md §6 order. On success the request is
/// structurally valid, signed by Phone A, unexpired, single-use, bound to the
/// known wallet/account, chain-whitelisted, and payload/source-consistent.
/// `viewerSummary` is checked separately by [`check_viewer_summary`] against
/// the signer's decoded transaction.
pub fn validate_request(
    request: &SignRequest,
    signer_a: &p256::ecdsa::VerifyingKey,
    replay: &mut ReplayCache,
    params: &ValidationParams<'_>,
) -> Result<(), ReasonCode> {
    validate_basic(request)?;
    verify_sig_a(request, signer_a).map_err(|_| ReasonCode::RequestInvalid)?;
    replay.check_not_used(&request.request_id, params.now)?;
    check_expiry(request, params.now, params.max_validity, params.clock_skew)?;
    let ttl = params
        .max_validity
        .saturating_add(params.clock_skew)
        .saturating_add(REPLAY_RETENTION_MARGIN_SECS);
    replay.record(&request.request_id, params.now, ttl)?;
    if !params.wallet_known {
        return Err(ReasonCode::WalletUnknown);
    }
    if let Some(derived) = params.derived_address.as_ref() {
        check_account_binding(request, derived)?;
    }
    check_chain(request.chain_id, params.chain_whitelist)?;
    validate_payload_and_source(request)?;
    Ok(())
}

fn invalid_response(message: &str) -> ProtocolError {
    ProtocolError::Invalid(message.to_owned())
}

/// Validate the response body (everything except that `sigB` is well-formed;
/// `verify_sig_b` checks the signature).
///
/// Conservative semantic rules beyond the schema:
/// * a `signed` response carries `result` and no `reasonCode` / `reason`;
/// * a `rejected` response carries `reasonCode` and no `result`;
/// * a transaction result carries non-empty `signedTx` and `txHash` and no
///   `signature`; a typedData/message result carries a non-empty `signature`
///   and no `signedTx` / `txHash`.
pub fn validate_response_shape(response: &SignResponse) -> Result<(), ProtocolError> {
    if response.v != PROTOCOL_VERSION {
        return Err(invalid_response("unsupported response version"));
    }
    if !(MIN_REQUEST_ID_LEN..=MAX_REQUEST_ID_LEN).contains(&response.request_id.len()) {
        return Err(invalid_response("bad requestId"));
    }
    match response.status {
        Status::Signed => {
            if response.reason_code.is_some() || response.reason.is_some() {
                return Err(invalid_response(
                    "signed response must not carry rejection fields",
                ));
            }
            let Some(result) = response.result.as_ref() else {
                return Err(invalid_response("signed response requires result"));
            };
            if !is_hex_address(&result.signer_address) {
                return Err(invalid_response("bad signerAddress"));
            }
            match result.kind {
                Kind::Transaction => {
                    if result.signature.is_some() {
                        return Err(invalid_response(
                            "transaction result must not carry signature",
                        ));
                    }
                    if result.signed_tx.as_deref().unwrap_or("").is_empty()
                        || result.tx_hash.as_deref().unwrap_or("").is_empty()
                    {
                        return Err(invalid_response(
                            "transaction result needs signedTx and txHash",
                        ));
                    }
                }
                Kind::TypedData | Kind::Message => {
                    if result.signed_tx.is_some() || result.tx_hash.is_some() {
                        return Err(invalid_response(
                            "message result must not carry signedTx or txHash",
                        ));
                    }
                    if result.signature.as_deref().unwrap_or("").is_empty() {
                        return Err(invalid_response("message result needs signature"));
                    }
                }
            }
        }
        Status::Rejected => {
            if response.result.is_some() {
                return Err(invalid_response("rejected response must not carry result"));
            }
            if response.reason_code.is_none() {
                return Err(invalid_response("rejected response requires reasonCode"));
            }
        }
    }
    if let Some(attestation) = response.yubikey_attestation.as_ref() {
        if attestation.attestation_type != "piv-9c-p256"
            || attestation.digest.is_empty()
            || attestation.signature.is_empty()
        {
            return Err(invalid_response("invalid yubikeyAttestation"));
        }
    }
    Ok(())
}

/// Verify that a response is bound to a specific request before Phone A
/// accepts it. Callers MUST still verify `sigB` with [`crate::crypto::verify_sig_b`].
///
/// Checks:
/// * response shape (version, status-dependent fields, attestation shape);
/// * `response.requestId == request.requestId`;
/// * for `signed` responses, `result.kind == request.kind`;
/// * `result.signerAddress` equals `derived_address` when supplied, otherwise
///   equals `request.account.address` (the address the request was bound to).
pub fn validate_response_for_request(
    request: &SignRequest,
    response: &SignResponse,
    derived_address: Option<[u8; 20]>,
) -> Result<(), ProtocolError> {
    validate_response_shape(response)?;
    if response.request_id != request.request_id {
        return Err(invalid_response(
            "response requestId does not match request",
        ));
    }
    if response.status == Status::Signed {
        let result = response
            .result
            .as_ref()
            .ok_or_else(|| invalid_response("signed response requires result"))?;
        if result.kind != request.kind {
            return Err(invalid_response(
                "response kind does not match request kind",
            ));
        }
        let expected = match derived_address {
            Some(derived) => Some(derived),
            None => parse_address(&request.account.address),
        };
        let expected = expected.ok_or_else(|| invalid_response("bad request account address"))?;
        let signer = parse_address(&result.signer_address)
            .ok_or_else(|| invalid_response("bad signerAddress"))?;
        if signer != expected {
            return Err(invalid_response(
                "signerAddress does not match the account address",
            ));
        }
    }
    Ok(())
}

/// Validate a watch-only descriptor body (signature checked by
/// [`crate::crypto::verify_watch_only`]): version, wallet id, at least one
/// valid account, and a non-empty chain list with positive unique chain ids.
pub fn validate_watch_only_shape(descriptor: &WatchOnlyDescriptor) -> Result<(), ProtocolError> {
    if descriptor.v != PROTOCOL_VERSION {
        return Err(invalid_response("unsupported watch-only version"));
    }
    if !is_lower_hex_32(&descriptor.wallet_id) {
        return Err(invalid_response("bad walletId"));
    }
    if descriptor.accounts.is_empty() {
        return Err(invalid_response("watch-only requires at least one account"));
    }
    for account in &descriptor.accounts {
        if !is_hex_address(&account.address) || !is_derivation_path(&account.path) {
            return Err(invalid_response("bad account in watch-only"));
        }
    }
    if descriptor.chains.is_empty() || descriptor.chains.contains(&0) {
        return Err(invalid_response("bad chains in watch-only"));
    }
    for (index, chain) in descriptor.chains.iter().enumerate() {
        if descriptor.chains[..index].contains(chain) {
            return Err(invalid_response("duplicate chain in watch-only"));
        }
    }
    Ok(())
}

/// Compare `viewerSummary` against the signer's independently decoded
/// transaction summary for `kind = transaction`. Fields that are absent in
/// `viewerSummary` are not compared; a present field must match (`to` is
/// compared case-insensitively because it is a hex address). For non-transaction
/// requests or a missing `viewerSummary`, the check passes.
pub fn check_viewer_summary(
    request: &SignRequest,
    decoded: &DecodedTxSummary,
) -> Result<(), ReasonCode> {
    if request.kind != Kind::Transaction {
        return Ok(());
    }
    let Some(summary) = request.viewer_summary.as_ref() else {
        return Ok(());
    };
    summary.compare(decoded)
}
