//! Outbound RPC secret redaction combining Verus-verified literal matching
//! (`oms_security_runtime::StreamingLiteralRedactor`) with deterministic pattern and JSON field
//! scrubbing (`CS-54`, `CS-55`, `CS-56`, `R19`).

mod streaming;

use std::fmt;

use oms_security_runtime::{
    DEFAULT_MAX_PATTERN_BYTES, MIN_REDACTED_KEY_BYTES, ProtectedSecret, RedactorError,
    StreamingLiteralRedactor,
};
use serde_json::Value;

pub(crate) use self::streaming::StreamingDeltaRedactor;
#[cfg(test)]
pub(crate) use self::streaming::take_valid_utf8_prefix;

/// Canonical sentinel emitted whenever secret material is scrubbed from outbound RPC frames.
pub const RPC_REDACTION_SENTINEL: &str = "[REDACTED]";

/// Maximum JSON nesting depth traversed during recursive value redaction (`CS-37`).
const MAX_JSON_REDACTION_DEPTH: usize = 64;

pub(super) const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk-live-",
    "sk-test-",
    "sk-",
    "xai-",
    "gsk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "AIza",
    "hf_",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
];

pub(super) const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "aws_secret_access_key",
    "proxy-authorization",
    "awssecretaccesskey",
    "proxyauthorization",
    "aws_access_key_id",
    "aws_session_token",
    "secret_access_key",
    "dpop_private_key",
    "awsaccesskeyid",
    "awssessiontoken",
    "secretaccesskey",
    "dpopprivatekey",
    "signing_secret",
    "signing-secret",
    "x-access-token",
    "signingsecret",
    "x-secret-key",
    "x-auth-token",
    "authorization",
    "refresh_token",
    "refresh-token",
    "client_secret",
    "client-secret",
    "session_token",
    "session-token",
    "access_token",
    "access-token",
    "bearer_token",
    "bearer-token",
    "refreshtoken",
    "clientsecret",
    "sessiontoken",
    "private_key",
    "private-key",
    "secret_key",
    "secret-key",
    "auth_token",
    "auth-token",
    "api_secret",
    "api-secret",
    "signing_key",
    "signing-key",
    "accesstoken",
    "bearertoken",
    "privatekey",
    "signingkey",
    "secretkey",
    "authtoken",
    "apisecret",
    "passphrase",
    "set-cookie",
    "set_cookie",
    "setcookie",
    "x-api-key",
    "password",
    "id_token",
    "id-token",
    "api_key",
    "api-key",
    "idtoken",
    "apikey",
    "passwd",
    "cookie",
    "secret",
    "token",
];

/// Non-secret metadata keys that end in `"token"` or `"secret"` suffixes (such as token counts or
/// opaque handle IDs) and must remain intact on the wire.
const SAFE_METADATA_FIELD_NAMES: &[&str] = &[
    "secret_handle",
    "secret_handle_id",
    "tokens_before",
    "tokens_after",
    "target_tokens",
    "estimated_tokens",
    "max_output_tokens",
    "input_tokens",
    "output_tokens",
    "total_tokens",
];

/// Secret redactor shared by [`crate::RpcServer`] for all outbound responses, events, and errors.
///
/// Implements a custom [`fmt::Debug`] that NEVER prints registered literal secrets (`CS-54`).
#[derive(Clone)]
pub struct RpcSecretRedactor {
    literal_redactor: Result<StreamingLiteralRedactor, RedactorError>,
}

impl Default for RpcSecretRedactor {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for RpcSecretRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut builder = formatter.debug_struct("RpcSecretRedactor");
        match &self.literal_redactor {
            Ok(redactor) => {
                builder.field("literal_redactor", redactor);
            }
            Err(error) => {
                builder.field("literal_redactor_error", error);
            }
        }
        builder.finish()
    }
}

impl RpcSecretRedactor {
    /// Construct a redactor with built-in pattern scrubbing and zero registered literal secrets.
    pub fn empty() -> Self {
        let literal_redactor = StreamingLiteralRedactor::new(Vec::new(), DEFAULT_MAX_PATTERN_BYTES);
        Self { literal_redactor }
    }

    /// Construct a redactor backed by an existing [`StreamingLiteralRedactor`] shared with
    /// `oms-runtime` so newly registered runtime secrets immediately apply to RPC output.
    pub const fn from_streaming(literal_redactor: StreamingLiteralRedactor) -> Self {
        Self {
            literal_redactor: Ok(literal_redactor),
        }
    }

    /// Construct a redactor seeded with protected literal secrets.
    pub fn with_secrets(secrets: Vec<ProtectedSecret>) -> Result<Self, RedactorError> {
        let max_len = secrets
            .iter()
            .map(|secret| secret.literal.len())
            .max()
            .unwrap_or(0)
            .max(DEFAULT_MAX_PATTERN_BYTES);
        let literal_redactor = StreamingLiteralRedactor::new(secrets, max_len)?;
        Ok(Self {
            literal_redactor: Ok(literal_redactor),
        })
    }

    /// Register an additional runtime secret literal dynamically (`CS-55`).
    pub fn protect_secret(&self, secret: ProtectedSecret) -> Result<(), RedactorError> {
        match &self.literal_redactor {
            Ok(redactor) => redactor.protect(secret),
            Err(error) => Err(error.clone()),
        }
    }

    /// Convenience helper registering a UTF-8 secret literal with [`RPC_REDACTION_SENTINEL`].
    ///
    /// Ignores literals shorter than [`MIN_REDACTED_KEY_BYTES`] to avoid garbling ordinary prose.
    pub fn protect_literal(
        &self,
        secret_id: impl Into<String>,
        literal: &str,
    ) -> Result<(), RedactorError> {
        if literal.len() < MIN_REDACTED_KEY_BYTES {
            return Ok(());
        }
        self.protect_secret(ProtectedSecret::new(
            secret_id,
            literal.as_bytes().to_vec(),
            RPC_REDACTION_SENTINEL.as_bytes().to_vec(),
        ))
    }

    /// Fork a fresh streaming literal redactor sharing the live rule set for chunk-split delta
    /// streams (`text.delta`, `thinking.delta`).
    pub fn fork_streaming(&self) -> Option<StreamingLiteralRedactor> {
        self.literal_redactor.as_ref().ok().cloned()
    }

    /// Scrub registered literals, PEM private keys, Bearer tokens, known API key prefixes, and
    /// inline credential assignments from `input`.
    pub fn redact_str(&self, input: &str) -> String {
        match &self.literal_redactor {
            Ok(redactor) => {
                let after_literals_bytes = redactor.redact_bytes(input.as_bytes());
                let after_literals = String::from_utf8_lossy(&after_literals_bytes);
                redact_patterns(&after_literals)
            }
            // Fail closed if the underlying literal redactor failed to initialize (`CS-34`).
            Err(_) => RPC_REDACTION_SENTINEL.to_owned(),
        }
    }

    /// Recursively scrub strings, object keys, and sensitive object fields in a JSON value in place.
    pub fn redact_json(&self, value: &mut Value) {
        self.redact_json_depth(value, 0);
    }

    /// Scrub `value` according to its logical key name `key` (and its redacted form), applying
    /// the same sensitivity classification used for object entries in [`Self::redact_json`]
    /// (`CS-55`, `R19`).
    ///
    /// Use this for key-value DTOs serialized as sibling fields (such as `config.set` results
    /// carrying `{"key": ..., "value": ...}`) where the logical key name is not a JSON object key.
    pub fn redact_keyed_value(&self, key: &str, value: &mut Value) {
        let sensitive_raw = is_sensitive_json_key(key);
        let redacted_key = self.redact_str(key);
        if sensitive_raw || is_sensitive_json_key(&redacted_key) {
            scrub_sensitive_json_value(value);
        } else {
            self.redact_json(value);
        }
    }

    fn redact_json_depth(&self, value: &mut Value, depth: usize) {
        if depth >= MAX_JSON_REDACTION_DEPTH {
            // Fail closed on pathological nesting so sensitive payloads hidden deep cannot bypass.
            *value = Value::String(RPC_REDACTION_SENTINEL.to_owned());
            return;
        }
        let next_depth = depth.saturating_add(1);
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                *text = self.redact_str(text);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_depth(item, next_depth);
                }
            }
            Value::Object(map) => {
                let entries = std::mem::take(map);
                let mut scrubbed = serde_json::Map::with_capacity(entries.len());
                for (key, mut entry) in entries {
                    let sensitive_raw = is_sensitive_json_key(&key);
                    let redacted_key = self.redact_str(&key);
                    if sensitive_raw || is_sensitive_json_key(&redacted_key) {
                        scrub_sensitive_json_value(&mut entry);
                    } else {
                        self.redact_json_depth(&mut entry, next_depth);
                    }
                    scrubbed.insert(redacted_key, entry);
                }
                *map = scrubbed;
            }
        }
    }
}

fn scrub_sensitive_json_value(entry: &mut Value) {
    match entry {
        Value::Null => {}
        Value::String(secret_val) => {
            if !secret_val.is_empty() && secret_val != RPC_REDACTION_SENTINEL {
                RPC_REDACTION_SENTINEL.clone_into(secret_val);
            }
        }
        Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            *entry = Value::String(RPC_REDACTION_SENTINEL.to_owned());
        }
    }
}

fn is_sensitive_json_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    if SAFE_METADATA_FIELD_NAMES.contains(&lower.as_str()) {
        return false;
    }
    let raw_bytes = raw_key.as_bytes();
    SENSITIVE_FIELD_NAMES.iter().any(|&sensitive| {
        if lower == sensitive {
            return true;
        }
        if !lower.ends_with(sensitive) {
            return false;
        }
        let Some(suffix_start) = lower.len().checked_sub(sensitive.len()) else {
            return false;
        };
        let Some(prev_idx) = suffix_start.checked_sub(1) else {
            return false;
        };
        let Some(&prev_byte) = raw_bytes.get(prev_idx) else {
            return false;
        };
        if matches!(prev_byte, b'_' | b'-' | b'.') {
            return true;
        }
        // Recognize camelCase compound boundaries (e.g. `dbPassword`, `oauthAccessToken`)
        // when the sensitive suffix begins with an uppercase ASCII letter after a lowercase/digit.
        raw_bytes
            .get(suffix_start)
            .is_some_and(u8::is_ascii_uppercase)
            && (prev_byte.is_ascii_lowercase() || prev_byte.is_ascii_digit())
    })
}

pub(super) fn redact_patterns(input: &str) -> String {
    let after_pem = redact_pem_private_keys(input);
    let after_urls = redact_url_userinfo(&after_pem);
    let mut output_lines = Vec::new();
    for line in after_urls.split('\n') {
        output_lines.push(redact_line_patterns(line));
    }
    output_lines.join("\n")
}

/// Redact `scheme://user:pass@host` credentials to `scheme://[REDACTED]@host` without letting a
/// slashless URL consume subsequent URLs or email addresses across punctuation delimiters.
fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let before_scheme = rest.get(..scheme_pos + 3).unwrap_or_default();
        out.push_str(before_scheme);
        let after_scheme = rest.get(scheme_pos + 3..).unwrap_or_default();

        let authority_end = after_scheme
            .find(is_url_authority_delimiter)
            .unwrap_or(after_scheme.len());
        let authority = after_scheme.get(..authority_end).unwrap_or_default();

        if let Some(at_pos) = authority.rfind('@') {
            if at_pos > 0 {
                out.push_str(RPC_REDACTION_SENTINEL);
                out.push_str(authority.get(at_pos..).unwrap_or_default());
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }

        rest = after_scheme.get(authority_end..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

pub(super) const fn is_url_authority_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '/' | '?' | '#' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>' | '\\' | '`'
        )
}

fn redact_pem_private_keys(text: &str) -> String {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const END_DASHER: &str = "-----";

    let mut out = String::with_capacity(text.len());
    let mut rest = text;

    while let Some(begin_pos) = rest.find(BEGIN_MARKER) {
        let before = rest.get(..begin_pos).unwrap_or_default();
        let from_begin = rest.get(begin_pos..).unwrap_or_default();
        let after_begin = from_begin.get(BEGIN_MARKER.len()..).unwrap_or_default();
        let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
        let header_segment = after_begin.get(..line_limit).unwrap_or_default();

        let matched_header = header_segment.find(END_DASHER).and_then(|close_pos| {
            let candidate = header_segment.get(..close_pos).unwrap_or_default().trim();
            is_private_key_pem_label(candidate).then_some((candidate, close_pos))
        });

        let Some((label, close_pos)) = matched_header else {
            out.push_str(before);
            out.push_str(BEGIN_MARKER);
            rest = after_begin;
            continue;
        };

        out.push_str(before);
        out.push_str(RPC_REDACTION_SENTINEL);

        let expected_end = format!("-----END {label}-----");
        let body_start = BEGIN_MARKER
            .len()
            .saturating_add(close_pos)
            .saturating_add(END_DASHER.len());
        let after_header = from_begin.get(body_start..).unwrap_or_default();

        if let Some(end_pos) = after_header.find(&expected_end) {
            let tail_start = end_pos.saturating_add(expected_end.len());
            rest = after_header.get(tail_start..).unwrap_or_default();
        } else {
            // Unterminated PEM private key block: redact fail-closed through end of input.
            rest = "";
            break;
        }
    }

    out.push_str(rest);
    out
}

pub(super) fn is_private_key_pem_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 64
        && label.contains("PRIVATE KEY")
        && label.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(byte, b' ' | b'-')
        })
}

fn redact_line_patterns(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = line.get(pos..).unwrap_or_default();
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary = prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        if let Some((prefix_len, secret_len)) = match_sensitive_assignment(remaining, prev_byte) {
            out.push_str(remaining.get(..prefix_len).unwrap_or_default());
            out.push_str(RPC_REDACTION_SENTINEL);
            pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
            continue;
        }

        if at_word_boundary {
            if let Some((prefix_len, secret_len)) = match_auth_scheme_token(remaining, prev_byte) {
                out.push_str(remaining.get(..prefix_len).unwrap_or_default());
                out.push_str(RPC_REDACTION_SENTINEL);
                pos = pos.saturating_add(prefix_len).saturating_add(secret_len);
                continue;
            }
            if let Some(secret_len) = match_known_secret_prefix(remaining) {
                out.push_str(RPC_REDACTION_SENTINEL);
                pos = pos.saturating_add(secret_len);
                continue;
            }
        }

        if let Some(ch) = remaining.chars().next() {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    out
}

fn match_auth_scheme_token(text: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    if prev_byte.is_some_and(|prev| prev.is_ascii_alphanumeric() || matches!(prev, b'-' | b'_')) {
        return None;
    }
    let (scheme_len, is_basic) = if text.len() > 6 && text.get(..6)?.eq_ignore_ascii_case("bearer")
    {
        (6, false)
    } else if text.len() > 5 && text.get(..5)?.eq_ignore_ascii_case("basic") {
        (5, true)
    } else {
        return None;
    };
    let after_word = text.get(scheme_len..)?;
    let trimmed = after_word.trim_start_matches([' ', '\t']);
    let ws_len = after_word.len().saturating_sub(trimmed.len());
    if ws_len == 0 {
        return None;
    }
    let prefix_len = scheme_len.saturating_add(ws_len);
    let val_start = text.get(prefix_len..)?;
    let token_len = take_token_len_allowing_sentinel(val_start);
    let candidate = val_start.get(..token_len)?;
    if candidate == RPC_REDACTION_SENTINEL {
        return None;
    }
    if is_basic {
        let is_basic_cred =
            looks_like_basic_credential(candidate) || candidate.starts_with(RPC_REDACTION_SENTINEL);
        is_basic_cred.then_some((prefix_len, token_len))
    } else {
        let min_ok =
            token_len >= MIN_REDACTED_KEY_BYTES || candidate.starts_with(RPC_REDACTION_SENTINEL);
        min_ok.then_some((prefix_len, token_len))
    }
}

fn looks_like_basic_credential(token: &str) -> bool {
    if token.len() < 4 {
        return false;
    }
    if decode_base64_contains_colon(token) {
        return true;
    }
    if token.len() < 12 {
        return false;
    }
    let has_upper = token.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_lower = token.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_digit_or_sym = token
        .bytes()
        .any(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-'));
    has_upper && (has_lower || has_digit_or_sym)
}

fn decode_base64_contains_colon(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() > 256 || bytes.len() % 4 == 1 {
        return false;
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        if byte == b'=' {
            break;
        }
        let val = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return false,
        };
        vals.push(val);
    }
    let mut decoded = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        if let (Some(&b0), Some(&b1)) = (chunk.first(), chunk.get(1)) {
            decoded.push((b0 << 2) | (b1 >> 4));
            if let Some(&b2) = chunk.get(2) {
                decoded.push((b1 << 4) | (b2 >> 2));
                if let Some(&b3) = chunk.get(3) {
                    decoded.push((b2 << 6) | b3);
                }
            }
        }
    }
    let Some(colon_pos) = decoded.iter().position(|&byte| byte == b':') else {
        return false;
    };
    colon_pos > 0
        && colon_pos.saturating_add(1) < decoded.len()
        && decoded
            .iter()
            .all(|&byte| byte.is_ascii_graphic() || byte == b' ')
}

fn match_known_secret_prefix(text: &str) -> Option<usize> {
    for &prefix in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = take_token_len(text);
            let min_len = if prefix == "AKIA" || prefix == "ASIA" {
                20
            } else {
                prefix.len().saturating_add(MIN_REDACTED_KEY_BYTES)
            };
            if token_len >= min_len {
                return Some(token_len);
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum ValueQuote {
    None,
    Plain(u8),
    Escaped(u8),
}

fn match_sensitive_assignment(text: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    let is_camel_boundary = prev_byte.is_some_and(|prev| {
        (prev.is_ascii_lowercase() || prev.is_ascii_digit())
            && text.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
    });
    if let Some(prev) = prev_byte {
        if prev.is_ascii_alphanumeric() && !is_camel_boundary {
            return None;
        }
    }
    let mut matched_key = None;
    for &key in SENSITIVE_FIELD_NAMES {
        if text.len() < key.len() {
            continue;
        }
        let Some(candidate) = text.get(..key.len()) else {
            continue;
        };
        if !candidate.eq_ignore_ascii_case(key) {
            continue;
        }
        if text
            .as_bytes()
            .get(key.len())
            .is_some_and(|next| next.is_ascii_alphanumeric() || matches!(next, b'_' | b'-'))
        {
            continue;
        }
        matched_key = Some((key, key.len()));
        break;
    }
    let (key, mut consumed) = matched_key?;

    // Allow closing quotes on JSON/quoted keys (e.g. `"access_token": "..."` or
    // `\"access_token\":\"...\"` inside serialized JSON strings).
    let after_key = text.get(consumed..)?;
    if after_key.starts_with("\\\"") || after_key.starts_with("\\'") {
        consumed = consumed.saturating_add(2);
    } else if after_key.starts_with('"') || after_key.starts_with('\'') {
        consumed = consumed.saturating_add(1);
    }

    let after_quote = text.get(consumed..)?;
    let trimmed_ws = after_quote.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_quote.len().saturating_sub(trimmed_ws.len()));

    let sep = trimmed_ws.as_bytes().first().copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let after_sep = text.get(consumed..)?;
    let trimmed_val_ws = after_sep.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_sep.len().saturating_sub(trimmed_val_ws.len()));

    let remaining_val = text.get(consumed..)?;
    let quote = if remaining_val.starts_with("\\\"") {
        consumed = consumed.saturating_add(2);
        ValueQuote::Escaped(b'"')
    } else if remaining_val.starts_with("\\'") {
        consumed = consumed.saturating_add(2);
        ValueQuote::Escaped(b'\'')
    } else if let Some(byte @ (b'"' | b'\'')) = remaining_val.as_bytes().first().copied() {
        consumed = consumed.saturating_add(1);
        ValueQuote::Plain(byte)
    } else {
        ValueQuote::None
    };

    let val_start = text.get(consumed..)?;

    match quote {
        ValueQuote::Plain(quote_byte) => {
            let val_len = scan_plain_quoted_len(val_start, quote_byte);
            if val_start.get(..val_len) == Some(RPC_REDACTION_SENTINEL) {
                return None;
            }
            (val_len >= 1).then_some((consumed, val_len))
        }
        ValueQuote::Escaped(quote_byte) => {
            let val_len = scan_escaped_quoted_len(val_start, quote_byte);
            if val_start.get(..val_len) == Some(RPC_REDACTION_SENTINEL) {
                return None;
            }
            (val_len >= 1).then_some((consumed, val_len))
        }
        ValueQuote::None => {
            if let Some(container_len) = balanced_json_container_len(val_start) {
                return Some((consumed, container_len));
            }
            let val_len = if matches!(
                key,
                "authorization" | "proxy-authorization" | "proxyauthorization"
            ) {
                val_start
                    .bytes()
                    .take_while(|&byte| !matches!(byte, b'\r' | b'\n' | b',' | b';' | b'}' | b']'))
                    .count()
            } else if matches!(key, "cookie" | "set-cookie" | "set_cookie" | "setcookie") {
                scan_unquoted_cookie_header_len(val_start)
            } else {
                take_token_len_allowing_sentinel(val_start)
            };
            let matched_val = val_start.get(..val_len)?;
            if matched_val == "null" || matched_val == RPC_REDACTION_SENTINEL {
                return None;
            }
            let min_ok = val_len >= 4
                || (matches!(key, "cookie" | "set-cookie" | "set_cookie" | "setcookie")
                    && val_len >= 3
                    && matched_val.contains('='));
            min_ok.then_some((consumed, val_len))
        }
    }
}

fn scan_unquoted_cookie_header_len(val_start: &str) -> usize {
    let bytes = val_start.as_bytes();
    let mut idx = 0usize;
    let mut in_quotes = false;
    while let Some(&byte) = bytes.get(idx) {
        if matches!(byte, b'\r' | b'\n') {
            break;
        }
        if in_quotes {
            if byte == b'\\' && idx.saturating_add(1) < bytes.len() {
                idx = idx.saturating_add(2);
                continue;
            }
            if byte == b'"' {
                in_quotes = false;
            }
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(byte, b'}' | b']') {
            break;
        }
        if byte == b'"' {
            in_quotes = true;
        }
        idx = idx.saturating_add(1);
    }
    while idx > 0
        && bytes
            .get(idx.saturating_sub(1))
            .is_some_and(u8::is_ascii_whitespace)
    {
        idx = idx.saturating_sub(1);
    }
    idx
}

fn scan_plain_quoted_len(val_start: &str, quote_byte: u8) -> usize {
    let bytes = val_start.as_bytes();
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == quote_byte || matches!(byte, b'\r' | b'\n') {
            break;
        }
        if byte == b'\\' {
            if let Some(&next) = bytes.get(idx.saturating_add(1)) {
                if next.is_ascii() && !matches!(next, b'\r' | b'\n') {
                    idx = idx.saturating_add(2);
                    continue;
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn scan_escaped_quoted_len(val_start: &str, quote_byte: u8) -> usize {
    let bytes = val_start.as_bytes();
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if matches!(byte, b'\r' | b'\n') {
            break;
        }
        if byte == b'\\' {
            if bytes.get(idx.saturating_add(1)) == Some(&quote_byte) {
                break;
            }
            if let Some(&next) = bytes.get(idx.saturating_add(1)) {
                if next.is_ascii() && !matches!(next, b'\r' | b'\n') {
                    idx = idx.saturating_add(2);
                    continue;
                }
            }
        }
        idx = idx.saturating_add(1);
    }
    idx
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContainerQuote {
    None,
    Plain,
    Escaped,
}

pub(super) fn balanced_json_container_len(val_start: &str) -> Option<usize> {
    let bytes = val_start.as_bytes();
    let first = bytes.first().copied()?;
    if !matches!(first, b'{' | b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut quote = ContainerQuote::None;
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if matches!(byte, b'\r' | b'\n') {
            return None;
        }
        match quote {
            ContainerQuote::Plain => {
                if byte == b'\\' {
                    if let Some(&next) = bytes.get(idx.saturating_add(1)) {
                        if next.is_ascii() && !matches!(next, b'\r' | b'\n') {
                            idx = idx.saturating_add(2);
                            continue;
                        }
                    }
                } else if byte == b'"' {
                    quote = ContainerQuote::None;
                }
                idx = idx.saturating_add(1);
            }
            ContainerQuote::Escaped => {
                if byte == b'\\' {
                    if bytes.get(idx.saturating_add(1)) == Some(&b'"') {
                        quote = ContainerQuote::None;
                        idx = idx.saturating_add(2);
                        continue;
                    }
                    if let Some(&next) = bytes.get(idx.saturating_add(1)) {
                        if next.is_ascii() && !matches!(next, b'\r' | b'\n') {
                            idx = idx.saturating_add(2);
                            continue;
                        }
                    }
                }
                idx = idx.saturating_add(1);
            }
            ContainerQuote::None => {
                if byte == b'\\' && bytes.get(idx.saturating_add(1)) == Some(&b'"') {
                    quote = ContainerQuote::Escaped;
                    idx = idx.saturating_add(2);
                    continue;
                }
                match byte {
                    b'"' => quote = ContainerQuote::Plain,
                    b'{' | b'[' => {
                        depth = depth.checked_add(1)?;
                        if depth > MAX_JSON_REDACTION_DEPTH {
                            return None;
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return idx.checked_add(1);
                        }
                    }
                    _ => {}
                }
                idx = idx.saturating_add(1);
            }
        }
    }
    None
}

pub(super) fn take_token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
        })
        .count()
}

/// Like [`take_token_len`], but continues across embedded `[REDACTED]` sentinels so a partially
/// literal-redacted prefix (e.g. `Bearer [REDACTED]_REAL_TOKEN`) never leaks its trailing suffix.
pub(super) fn take_token_len_allowing_sentinel(text: &str) -> usize {
    let mut pos = 0usize;
    while pos < text.len() {
        let rest = text.get(pos..).unwrap_or_default();
        if rest.starts_with(RPC_REDACTION_SENTINEL) {
            pos = pos.saturating_add(RPC_REDACTION_SENTINEL.len());
            continue;
        }
        let step = take_token_len(rest);
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }
    pos
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn unterminated_pem_private_key_fails_closed_through_end_of_input() {
        let redactor = RpcSecretRedactor::empty();
        let leaked = "prefix -----BEGIN EC PRIVATE KEY-----\nSECRET_BODY_LINE\nTRAILING";
        let scrubbed = redactor.redact_str(leaked);
        assert_eq!(scrubbed, "prefix [REDACTED]");
        assert!(!scrubbed.contains("SECRET_BODY_LINE"));
        assert!(!scrubbed.contains("TRAILING"));
    }

    #[test]
    fn deeply_nested_json_payload_fails_closed_at_depth_limit() {
        let redactor = RpcSecretRedactor::empty();
        let mut nested = json!("deep-leaf-value");
        for _ in 0..80 {
            nested = json!({ "next": nested });
        }
        redactor.redact_json(&mut nested);
        let serialized = serde_json::to_string(&nested).unwrap();
        assert!(!serialized.contains("deep-leaf-value"));
        assert!(serialized.contains(RPC_REDACTION_SENTINEL));
    }

    #[test]
    fn serialized_json_and_quoted_sensitive_assignments_are_scrubbed_inside_strings() {
        let redactor = RpcSecretRedactor::empty();
        let cases = [
            (
                r#"{"access_token":"raw-secret-123456"}"#,
                "raw-secret-123456",
            ),
            (r#"{"password": "hunter2"}"#, "hunter2"),
            (r#"{"password": "raw"}"#, "raw"),
            (r#"{"password": 12345678}"#, "12345678"),
            (r#"{"api_key": {"value": "raw"}, "safe": "ok"}"#, "raw"),
            (r#"{"token": ["raw", "secret"], "safe": "ok"}"#, "raw"),
            (
                r#"{\"access_token\":\"nested-raw-secret\"}"#,
                "nested-raw-secret",
            ),
            (
                r#"{\"api_key\": {\"value\": \"escaped-raw\"}}"#,
                "escaped-raw",
            ),
            (
                "{'api_key': 'single-quoted-secret'}",
                "single-quoted-secret",
            ),
        ];
        for (input, forbidden) in cases {
            let scrubbed = redactor.redact_str(input);
            assert!(
                !scrubbed.contains(forbidden),
                "secret `{forbidden}` leaked in `{scrubbed}` (from `{input}`)"
            );
            assert!(
                scrubbed.contains(RPC_REDACTION_SENTINEL),
                "expected sentinel in `{scrubbed}` (from `{input}`)"
            );
            // Redaction must be idempotent.
            assert_eq!(redactor.redact_str(&scrubbed), scrubbed);
        }

        // Safe metadata and explicit JSON null values remain intact.
        let safe = r#"{"secret_handle":"sec-openai-1","estimated_tokens":42,"password":null}"#;
        assert_eq!(redactor.redact_str(safe), safe);
    }

    #[test]
    fn json_redaction_scrubs_object_keys_and_non_string_sensitive_values() {
        let redactor = RpcSecretRedactor::empty();
        redactor
            .protect_literal("custom-key", "custom-literal-secret-key")
            .unwrap();

        let mut payload = json!({
            "sk-live-secretkey0123456789": "entry-value",
            "custom-literal-secret-key": "literal-entry",
            "password": 12_345_678,
            "api_key": { "value": "raw-nested" },
            "token": ["raw-item", 99],
            "secret": true,
            "access_token": null,
            "secret_handle": "sec-openai-1",
            "estimated_tokens": 42
        });
        redactor.redact_json(&mut payload);

        let serialized = serde_json::to_string(&payload).unwrap();
        for forbidden in [
            "sk-live-secretkey0123456789",
            "custom-literal-secret-key",
            "12345678",
            "raw-nested",
            "raw-item",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "forbidden fragment `{forbidden}` leaked in `{serialized}`"
            );
        }
        assert_eq!(payload["password"], RPC_REDACTION_SENTINEL);
        assert_eq!(payload["api_key"], RPC_REDACTION_SENTINEL);
        assert_eq!(payload["token"], RPC_REDACTION_SENTINEL);
        assert_eq!(payload["secret"], RPC_REDACTION_SENTINEL);
        assert_eq!(payload["access_token"], Value::Null);
        assert_eq!(payload["secret_handle"], "sec-openai-1");
        assert_eq!(payload["estimated_tokens"], 42);
    }

    #[test]
    fn camel_case_secret_keys_and_keyed_values_are_scrubbed_consistently() {
        let redactor = RpcSecretRedactor::empty();

        let mut camel_payload = json!({
            "accessToken": "raw-access-1",
            "refreshToken": "raw-refresh-2",
            "clientSecret": "raw-client-3",
            "privateKey": "raw-priv-4",
            "secretKey": "raw-secret-5",
            "bearerToken": "raw-bearer-6",
            "authToken": "raw-auth-7",
            "sessionToken": "raw-session-8",
            "oauthAccessToken": "raw-oauth-9",
            "dbPassword": 98_765_432,
            "serviceApiKey": ["raw-arr-10"],
            "secretHandle": "sec-openai-1",
            "estimatedTokens": 64,
            "notsecret": "keep-me"
        });
        redactor.redact_json(&mut camel_payload);
        let serialized = serde_json::to_string(&camel_payload).unwrap();
        for forbidden in [
            "raw-access-1",
            "raw-refresh-2",
            "raw-client-3",
            "raw-priv-4",
            "raw-secret-5",
            "raw-bearer-6",
            "raw-auth-7",
            "raw-session-8",
            "raw-oauth-9",
            "98765432",
            "raw-arr-10",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "camelCase secret `{forbidden}` leaked in `{serialized}`"
            );
        }
        assert_eq!(camel_payload["secretHandle"], "sec-openai-1");
        assert_eq!(camel_payload["estimatedTokens"], 64);
        assert_eq!(camel_payload["notsecret"], "keep-me");

        // Serialized JSON strings with camelCase secret assignments are also scrubbed.
        for (key, secret) in [
            ("accessToken", "inline-access-val"),
            ("refreshToken", "inline-refresh-val"),
            ("clientSecret", "inline-client-val"),
            ("privateKey", "inline-priv-val"),
            ("secretKey", "inline-secret-val"),
            ("bearerToken", "inline-bearer-val"),
            ("authToken", "inline-auth-val"),
            ("sessionToken", "inline-session-val"),
        ] {
            let text = format!(r#"{{"{key}":"{secret}"}}"#);
            let scrubbed = redactor.redact_str(&text);
            assert!(
                !scrubbed.contains(secret),
                "inline camelCase key `{key}` leaked `{secret}` in `{scrubbed}`"
            );
            assert!(scrubbed.contains(RPC_REDACTION_SENTINEL));
            assert_eq!(redactor.redact_str(&scrubbed), scrubbed);
        }

        // Keyed-value redaction scrubs sensitive sibling key/value pairs across all JSON types.
        for (key, mut value) in [
            ("db.password", json!("hunter2")),
            ("db.password", json!(12_345_678)),
            ("db.password", json!(true)),
            ("oauth.token", json!(["array-raw-secret"])),
            ("service.api_key", json!({ "value": "nested-raw-secret" })),
            ("oauth.accessToken", json!("camel-keyed-secret")),
            ("dbPassword", json!("compound-keyed-secret")),
        ] {
            redactor.redact_keyed_value(key, &mut value);
            assert_eq!(
                value, RPC_REDACTION_SENTINEL,
                "expected key `{key}` value to be redacted"
            );
        }

        let mut null_secret = Value::Null;
        redactor.redact_keyed_value("db.password", &mut null_secret);
        assert_eq!(null_secret, Value::Null);

        let mut non_sensitive = json!({ "theme": "dark", "accessToken": "nested-secret" });
        redactor.redact_keyed_value("ui.preferences", &mut non_sensitive);
        assert_eq!(non_sensitive["theme"], "dark");
        assert_eq!(non_sensitive["accessToken"], RPC_REDACTION_SENTINEL);
    }
}
