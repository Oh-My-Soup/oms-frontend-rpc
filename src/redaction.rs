//! Outbound RPC secret redaction combining Verus-verified literal matching
//! (`oms_security_runtime::StreamingLiteralRedactor`) with deterministic pattern and JSON field
//! scrubbing (`CS-54`, `CS-55`, `CS-56`, `R19`).

use std::fmt;

use oms_security_runtime::{
    DEFAULT_MAX_PATTERN_BYTES, MIN_REDACTED_KEY_BYTES, ProtectedSecret, RedactorError,
    StreamingLiteralRedactor,
};
use serde_json::Value;

/// Canonical sentinel emitted whenever secret material is scrubbed from outbound RPC frames.
pub const RPC_REDACTION_SENTINEL: &str = "[REDACTED]";

/// Maximum JSON nesting depth traversed during recursive value redaction (`CS-37`).
const MAX_JSON_REDACTION_DEPTH: usize = 64;

const KNOWN_SECRET_PREFIXES: &[&str] = &[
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

const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "aws_secret_access_key",
    "awssecretaccesskey",
    "proxy-authorization",
    "aws_access_key_id",
    "aws_session_token",
    "secret_access_key",
    "dpop_private_key",
    "x-access-token",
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
    "x-api-key",
    "password",
    "api_key",
    "api-key",
    "apikey",
    "passwd",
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
    literal_redactor: Option<StreamingLiteralRedactor>,
}

impl Default for RpcSecretRedactor {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for RpcSecretRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RpcSecretRedactor")
            .field("literal_redactor", &self.literal_redactor)
            .finish()
    }
}

impl RpcSecretRedactor {
    /// Construct a redactor with built-in pattern scrubbing and zero registered literal secrets.
    pub fn empty() -> Self {
        let literal_redactor =
            StreamingLiteralRedactor::new(Vec::new(), DEFAULT_MAX_PATTERN_BYTES).ok();
        Self { literal_redactor }
    }

    /// Construct a redactor backed by an existing [`StreamingLiteralRedactor`] shared with
    /// `oms-runtime` so newly registered runtime secrets immediately apply to RPC output.
    pub const fn from_streaming(literal_redactor: StreamingLiteralRedactor) -> Self {
        Self {
            literal_redactor: Some(literal_redactor),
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
            literal_redactor: Some(literal_redactor),
        })
    }

    /// Register an additional runtime secret literal dynamically (`CS-55`).
    pub fn protect_secret(&self, secret: ProtectedSecret) -> Result<(), RedactorError> {
        if let Some(redactor) = &self.literal_redactor {
            redactor.protect(secret)?;
        }
        Ok(())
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
        self.literal_redactor.clone()
    }

    /// Scrub registered literals, PEM private keys, Bearer tokens, known API key prefixes, and
    /// inline credential assignments from `input`.
    pub fn redact_str(&self, input: &str) -> String {
        if let Some(redactor) = &self.literal_redactor {
            let after_literals_bytes = redactor.redact_bytes(input.as_bytes());
            let after_literals = String::from_utf8_lossy(&after_literals_bytes);
            redact_patterns(&after_literals)
        } else {
            redact_patterns(input)
        }
    }

    /// Recursively scrub strings and sensitive object fields in a JSON value in place.
    pub fn redact_json(&self, value: &mut Value) {
        self.redact_json_depth(value, 0);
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
                for (key, entry) in map.iter_mut() {
                    if is_sensitive_json_key(key) {
                        if let Value::String(secret_val) = entry {
                            if !secret_val.is_empty() && secret_val != RPC_REDACTION_SENTINEL {
                                RPC_REDACTION_SENTINEL.clone_into(secret_val);
                            }
                        } else {
                            self.redact_json_depth(entry, next_depth);
                        }
                    } else {
                        self.redact_json_depth(entry, next_depth);
                    }
                }
            }
        }
    }
}

fn is_sensitive_json_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    if SAFE_METADATA_FIELD_NAMES.contains(&lower.as_str()) {
        return false;
    }
    SENSITIVE_FIELD_NAMES.iter().any(|&sensitive| {
        lower == sensitive
            || (lower.ends_with(sensitive)
                && lower
                    .as_bytes()
                    .get(
                        lower
                            .len()
                            .saturating_sub(sensitive.len())
                            .saturating_sub(1),
                    )
                    .is_some_and(|prev| matches!(prev, b'_' | b'-' | b'.')))
    })
}

fn redact_patterns(input: &str) -> String {
    let after_pem = redact_pem_private_keys(input);
    let mut output_lines = Vec::new();
    for line in after_pem.split('\n') {
        output_lines.push(redact_line_patterns(line));
    }
    output_lines.join("\n")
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

fn is_private_key_pem_label(label: &str) -> bool {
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
            if let Some((prefix_len, secret_len)) = match_bearer_token(remaining) {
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

fn match_bearer_token(text: &str) -> Option<(usize, usize)> {
    if text.len() <= 6 || !text.get(..6)?.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let after_word = text.get(6..)?;
    let trimmed = after_word.trim_start_matches([' ', '\t']);
    let ws_len = after_word.len().saturating_sub(trimmed.len());
    if ws_len == 0 {
        return None;
    }
    let prefix_len = 6usize.saturating_add(ws_len);
    let val_start = text.get(prefix_len..)?;
    if val_start.starts_with(RPC_REDACTION_SENTINEL) {
        return None;
    }
    let token_len = take_token_len(val_start);
    (token_len >= MIN_REDACTED_KEY_BYTES).then_some((prefix_len, token_len))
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

fn match_sensitive_assignment(text: &str, prev_byte: Option<u8>) -> Option<(usize, usize)> {
    if let Some(prev) = prev_byte {
        if prev.is_ascii_alphanumeric() {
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

    let after_key = text.get(consumed..)?;
    let trimmed_ws = after_key.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_key.len().saturating_sub(trimmed_ws.len()));

    let sep = trimmed_ws.as_bytes().first().copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let after_sep = text.get(consumed..)?;
    let trimmed_val_ws = after_sep.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_sep.len().saturating_sub(trimmed_val_ws.len()));

    let quote = match text.as_bytes().get(consumed).copied() {
        Some(byte @ (b'"' | b'\'')) => {
            consumed = consumed.saturating_add(1);
            Some(byte)
        }
        _ => None,
    };

    let val_start = text.get(consumed..)?;
    if val_start.starts_with(RPC_REDACTION_SENTINEL) {
        return None;
    }

    let val_len = match quote {
        Some(quote_byte) => val_start
            .bytes()
            .take_while(|&byte| byte != quote_byte && !matches!(byte, b'\r' | b'\n'))
            .count(),
        None if matches!(key, "authorization" | "proxy-authorization") => val_start
            .bytes()
            .take_while(|&byte| !matches!(byte, b'\r' | b'\n' | b',' | b';' | b'}' | b']'))
            .count(),
        None => take_token_len(val_start),
    };

    (val_len >= 4).then_some((consumed, val_len))
}

fn take_token_len(text: &str) -> usize {
    text.bytes()
        .take_while(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
        })
        .count()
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
}
