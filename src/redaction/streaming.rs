//! Bounded streaming pattern and cross-line PEM private-key redactor for chunked RPC deltas
//! (`text.delta`, `thinking.delta`, `CS-34`, `CS-37`, `CS-56`, `R19`).

use oms_security_runtime::StreamingLiteralRedactor;

use super::{
    KNOWN_SECRET_PREFIXES, RPC_REDACTION_SENTINEL, SENSITIVE_FIELD_NAMES, is_private_key_pem_label,
    is_url_authority_delimiter, redact_patterns,
};

const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_DASHES: &str = "-----";

/// Maximum un-emitted single-line buffer retained per active delta stream (`CS-37`).
const MAX_STREAM_PENDING_BYTES: usize = 16 * 1024;

/// Bounded tail preserved when compacting an oversized single line without newlines (`CS-37`).
const MAX_OVERFLOW_HOLDBACK_BYTES: usize = 256;

/// Stateful streaming redactor combining Verus-verified literal matching with cross-chunk pattern
/// and cross-line PEM private-key scrubbing for one `(session_id, turn_id, kind)` delta stream.
pub(crate) struct StreamingDeltaRedactor {
    literal: StreamingLiteralRedactor,
    utf8_tail: Vec<u8>,
    pattern: StreamingPatternState,
}

struct StreamingPatternState {
    pending: String,
    in_pem_end_marker: Option<String>,
    pem_end_tail: String,
    suppress_until_newline: bool,
}

impl StreamingDeltaRedactor {
    pub(crate) const fn new(literal: StreamingLiteralRedactor) -> Self {
        Self {
            literal,
            utf8_tail: Vec::new(),
            pattern: StreamingPatternState {
                pending: String::new(),
                in_pem_end_marker: None,
                pem_end_tail: String::new(),
                suppress_until_newline: false,
            },
        }
    }

    /// Push one UTF-8 delta chunk and return the safely redacted prefix ready to emit now.
    pub(crate) fn push_chunk(&mut self, chunk: &str) -> String {
        if chunk.is_empty() {
            return String::new();
        }
        if self.literal.max_holdback_bytes() > 0 {
            let safe_bytes = self.literal.push_chunk(chunk.as_bytes());
            if safe_bytes.is_empty() {
                return String::new();
            }
            self.utf8_tail.extend_from_slice(&safe_bytes);
            let text = take_valid_utf8_prefix(&mut self.utf8_tail);
            if text.is_empty() {
                return String::new();
            }
            self.pattern.push_text(&text)
        } else {
            self.pattern.push_text(chunk)
        }
    }

    /// Flush all remaining held-back bytes at turn end, error, or shutdown, failing closed on
    /// unterminated PEM private-key blocks and runaway suppressed headers (`CS-34`).
    pub(crate) fn finish(self) -> String {
        let Self {
            literal,
            mut utf8_tail,
            mut pattern,
        } = self;
        let mut out = String::new();
        let tail_bytes = literal.finish();
        if !tail_bytes.is_empty() || !utf8_tail.is_empty() {
            utf8_tail.extend_from_slice(&tail_bytes);
            let remaining_utf8 = String::from_utf8_lossy(&utf8_tail).into_owned();
            utf8_tail.clear();
            if !remaining_utf8.is_empty() {
                out.push_str(&pattern.push_text(&remaining_utf8));
            }
        }
        out.push_str(&pattern.finish());
        out
    }
}

impl StreamingPatternState {
    fn finish(mut self) -> String {
        if self.in_pem_end_marker.is_some() || self.suppress_until_newline {
            // Unterminated PEM private-key body or suppressed runaway header fails closed.
            self.pem_end_tail.clear();
            self.pending.clear();
            return String::new();
        }
        if self.pending.is_empty() {
            return String::new();
        }
        let flushed = redact_patterns(&self.pending);
        self.pending.clear();
        flushed
    }

    fn push_text(&mut self, incoming: &str) -> String {
        let mut out = String::new();
        let mut remaining = incoming.to_owned();

        while !remaining.is_empty() {
            if self.suppress_until_newline {
                if let Some(nl_pos) = remaining.find('\n') {
                    out.push('\n');
                    self.suppress_until_newline = false;
                    remaining = remaining
                        .get(nl_pos.saturating_add(1)..)
                        .unwrap_or_default()
                        .to_owned();
                    continue;
                }
                return out;
            }

            if let Some(expected_end) = self.in_pem_end_marker.clone() {
                self.pem_end_tail.push_str(&remaining);
                remaining.clear();
                if let Some(end_pos) = self.pem_end_tail.find(&expected_end) {
                    let after_end = end_pos.saturating_add(expected_end.len());
                    remaining = self
                        .pem_end_tail
                        .get(after_end..)
                        .unwrap_or_default()
                        .to_owned();
                    self.pem_end_tail.clear();
                    self.in_pem_end_marker = None;
                    continue;
                }
                let keep_bytes = expected_end.len().saturating_sub(1);
                trim_leading_to_tail(&mut self.pem_end_tail, keep_bytes);
                return out;
            }

            self.pending.push_str(&remaining);
            remaining.clear();

            // 1. Check for a complete `-----BEGIN <PRIVATE KEY>-----` header anywhere in pending.
            if let Some((begin_pos, header_end, label)) = find_complete_pem_begin(&self.pending) {
                let before = self.pending.get(..begin_pos).unwrap_or_default();
                if !before.is_empty() {
                    out.push_str(&redact_patterns(before));
                }
                out.push_str(RPC_REDACTION_SENTINEL);
                let after = self
                    .pending
                    .get(header_end..)
                    .unwrap_or_default()
                    .to_owned();
                self.pending.clear();
                self.in_pem_end_marker = Some(format!("-----END {label}-----"));
                remaining = after;
                continue;
            }

            // 2. Flush all complete `\n`-terminated lines (guaranteed not to open a PEM block).
            if let Some(last_nl) = self.pending.rfind('\n') {
                let split_at = last_nl.saturating_add(1);
                let complete = self.pending.get(..split_at).unwrap_or_default();
                out.push_str(&redact_patterns(complete));
                self.pending.drain(..split_at);
            }

            // 3. Emit any safely terminated prefix of the remaining single line.
            let emit_len = safe_streaming_emit_len(&self.pending);
            if emit_len > 0 {
                let safe_prefix = self.pending.get(..emit_len).unwrap_or_default();
                out.push_str(&redact_patterns(safe_prefix));
                self.pending.drain(..emit_len);
            }

            // 4. Enforce CS-37 per-stream memory bound fail-closed on giant lines without `\n`.
            if self.pending.len() > MAX_STREAM_PENDING_BYTES {
                if has_unterminated_header_clause(&self.pending) {
                    out.push_str(&redact_patterns(&self.pending));
                    self.pending.clear();
                    self.suppress_until_newline = true;
                } else if let Some(url_start) = find_pending_url_start(&self.pending) {
                    let before = self.pending.get(..url_start).unwrap_or_default();
                    if !before.is_empty() {
                        out.push_str(&redact_patterns(before));
                    }
                    out.push_str("://");
                    out.push_str(RPC_REDACTION_SENTINEL);
                    self.pending.clear();
                    self.suppress_until_newline = true;
                } else {
                    let target_cut = self
                        .pending
                        .len()
                        .saturating_sub(MAX_OVERFLOW_HOLDBACK_BYTES);
                    let cut = self.pending.floor_char_boundary(target_cut);
                    if cut > 0 {
                        let prefix = self.pending.get(..cut).unwrap_or_default();
                        out.push_str(&redact_patterns(prefix));
                        self.pending.drain(..cut);
                    }
                }
            }
        }

        out
    }
}

/// Extract the longest valid UTF-8 prefix from `buf`, leaving only an incomplete trailing
/// multi-byte sequence (if any) in `buf`.
pub(crate) fn take_valid_utf8_prefix(buf: &mut Vec<u8>) -> String {
    match std::str::from_utf8(buf) {
        Ok(valid) => {
            let text = valid.to_owned();
            buf.clear();
            text
        }
        Err(error) => {
            let valid_up_to = error.valid_up_to();
            if error.error_len().is_none() {
                let prefix = buf
                    .get(..valid_up_to)
                    .and_then(|slice| std::str::from_utf8(slice).ok())
                    .unwrap_or_default()
                    .to_owned();
                buf.drain(..valid_up_to);
                prefix
            } else {
                let text = String::from_utf8_lossy(buf).into_owned();
                buf.clear();
                text
            }
        }
    }
}

fn trim_leading_to_tail(buf: &mut String, max_tail_bytes: usize) {
    if buf.len() <= max_tail_bytes {
        return;
    }
    let mut drop_end = buf.len().saturating_sub(max_tail_bytes);
    while drop_end < buf.len() && !buf.is_char_boundary(drop_end) {
        drop_end = drop_end.saturating_add(1);
    }
    buf.drain(..drop_end);
}

/// Find the earliest complete `-----BEGIN <PRIVATE KEY LABEL>-----` header in `text`.
fn find_complete_pem_begin(text: &str) -> Option<(usize, usize, String)> {
    let mut search_from = 0usize;
    while let Some(rel) = text.get(search_from..)?.find(PEM_BEGIN_PREFIX) {
        let begin_pos = search_from.saturating_add(rel);
        let after_begin_idx = begin_pos.saturating_add(PEM_BEGIN_PREFIX.len());
        let after_begin = text.get(after_begin_idx..)?;
        let line_limit = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
        let header_segment = after_begin.get(..line_limit)?;
        if let Some(close_pos) = header_segment.find(PEM_END_DASHES) {
            let candidate = header_segment.get(..close_pos)?.trim();
            if is_private_key_pem_label(candidate) {
                let header_end = after_begin_idx
                    .saturating_add(close_pos)
                    .saturating_add(PEM_END_DASHES.len());
                return Some((begin_pos, header_end, candidate.to_owned()));
            }
        }
        search_from = after_begin_idx;
    }
    None
}

/// Compute the largest UTF-8 byte offset in a single `\n`-free `line` that can be redacted and
/// emitted immediately without splitting any cross-chunk secret pattern.
fn safe_streaming_emit_len(line: &str) -> usize {
    if line.is_empty() {
        return 0;
    }

    let mut limit = line.len();

    // 1. Hold back any unclosed `-----BEGIN ...` header or partial prefix of `-----BEGIN `.
    if let Some(pem_start) = find_pending_pem_start(line) {
        limit = limit.min(pem_start);
    }

    // 2. Hold back any active URL authority (`://` without a closing delimiter) or partial `://`.
    if let Some(url_start) = find_pending_url_start(line) {
        limit = limit.min(url_start);
    }

    // 3. Hold back any active sensitive assignment, Authorization/Cookie header, Bearer/Basic
    //    token, or known secret prefix extending to the end of `line`.
    if let Some(clause_start) = find_open_secret_clause_start(line) {
        limit = limit.min(clause_start);
    }

    // 4. Within `line[..limit]`, hold back any trailing incomplete key/scheme/prefix fragment
    //    that could complete into a secret when the next chunk arrives.
    if limit == line.len() {
        limit = limit.min(find_trailing_candidate_start(line));
    }

    line.floor_char_boundary(limit)
}

fn find_pending_pem_start(line: &str) -> Option<usize> {
    if let Some(begin_pos) = line.rfind(PEM_BEGIN_PREFIX) {
        // Complete private-key headers were already consumed before calling this function; any
        // trailing `-----BEGIN ` without closing `-----` (up to max valid header length) must wait.
        let after_begin = line.get(begin_pos.saturating_add(PEM_BEGIN_PREFIX.len())..)?;
        if !after_begin.contains(PEM_END_DASHES) && after_begin.len() <= 72 {
            return Some(begin_pos);
        }
    }
    // Check if `line` ends with a non-empty strict prefix of `-----BEGIN ` (e.g. `-`, `---`, `-----BEG`).
    let max_check = PEM_BEGIN_PREFIX.len().saturating_sub(1).min(line.len());
    for prefix_len in (1..=max_check).rev() {
        let start = line.len().saturating_sub(prefix_len);
        if line.is_char_boundary(start)
            && PEM_BEGIN_PREFIX
                .get(..prefix_len)
                .is_some_and(|want| line.get(start..) == Some(want))
        {
            return Some(start);
        }
    }
    None
}

fn find_pending_url_start(line: &str) -> Option<usize> {
    if let Some(scheme_pos) = line.rfind("://") {
        let after_scheme = line.get(scheme_pos.saturating_add(3)..).unwrap_or_default();
        if !after_scheme.chars().any(is_url_authority_delimiter) {
            return Some(scheme_pos);
        }
    }
    if line.ends_with(":/") {
        return Some(line.len().saturating_sub(2));
    }
    if line.ends_with(':') {
        return Some(line.len().saturating_sub(1));
    }
    None
}

fn has_unterminated_header_clause(line: &str) -> bool {
    find_open_secret_clause_start(line).is_some()
}

/// Scan `line` for any active secret clause (header, assignment, Bearer/Basic token, or known
/// prefix token) that reaches the end of `line` without a terminating boundary.
fn find_open_secret_clause_start(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        let remaining = line.get(pos..)?;
        let prev_byte = pos.checked_sub(1).and_then(|idx| bytes.get(idx).copied());
        let at_word_boundary = prev_byte.is_none_or(|prev| !prev.is_ascii_alphanumeric());

        if let Some(status) = inspect_sensitive_assignment_tail(remaining, prev_byte) {
            match status {
                ClauseStatus::Open => return Some(pos),
                ClauseStatus::Closed(consumed) => {
                    pos = pos.saturating_add(consumed.max(1));
                    continue;
                }
            }
        }

        if at_word_boundary {
            if let Some(status) = inspect_auth_scheme_tail(remaining, prev_byte) {
                match status {
                    ClauseStatus::Open => return Some(pos),
                    ClauseStatus::Closed(consumed) => {
                        pos = pos.saturating_add(consumed.max(1));
                        continue;
                    }
                }
            }

            if let Some(status) = inspect_known_prefix_tail(remaining) {
                match status {
                    ClauseStatus::Open => return Some(pos),
                    ClauseStatus::Closed(consumed) => {
                        pos = pos.saturating_add(consumed.max(1));
                        continue;
                    }
                }
            }
        }

        let ch = remaining.chars().next()?;
        pos = pos.saturating_add(ch.len_utf8());
    }

    None
}

enum ClauseStatus {
    Open,
    Closed(usize),
}

fn inspect_sensitive_assignment_tail(text: &str, prev_byte: Option<u8>) -> Option<ClauseStatus> {
    let is_camel_boundary = prev_byte.is_some_and(|prev| {
        (prev.is_ascii_lowercase() || prev.is_ascii_digit())
            && text.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
    });
    if let Some(prev) = prev_byte {
        if prev.is_ascii_alphanumeric() && !is_camel_boundary {
            return None;
        }
    }

    let mut matched = None;
    for &key in SENSITIVE_FIELD_NAMES {
        if text.len() < key.len() {
            continue;
        }
        let candidate = text.get(..key.len())?;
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
        matched = Some((key, key.len()));
        break;
    }
    let (key, mut consumed) = matched?;

    let after_key = text.get(consumed..)?;
    if after_key.starts_with("\\\"") || after_key.starts_with("\\'") {
        consumed = consumed.saturating_add(2);
    } else if after_key.starts_with('"') || after_key.starts_with('\'') {
        consumed = consumed.saturating_add(1);
    }

    let after_quote = text.get(consumed..)?;
    let trimmed_ws = after_quote.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_quote.len().saturating_sub(trimmed_ws.len()));
    if trimmed_ws.is_empty() {
        // Key followed only by optional quote/spaces at end of chunk: next chunk may bring `:` or `=`.
        return Some(ClauseStatus::Open);
    }

    let sep = trimmed_ws.as_bytes().first().copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }
    consumed = consumed.saturating_add(1);

    let after_sep = text.get(consumed..)?;
    let trimmed_val_ws = after_sep.trim_start_matches([' ', '\t']);
    consumed = consumed.saturating_add(after_sep.len().saturating_sub(trimmed_val_ws.len()));
    let val_start = text.get(consumed..)?;
    if val_start.is_empty() {
        return Some(ClauseStatus::Open);
    }

    // Quoted value (`"..."`, `'...'`, `\"...\"`, `\'...\'`).
    if val_start.starts_with("\\\"") || val_start.starts_with("\\'") {
        let quote_byte = val_start.as_bytes().get(1).copied()?;
        let body = val_start.get(2..)?;
        return Some(scan_escaped_quote_status(
            body,
            quote_byte,
            consumed.saturating_add(2),
        ));
    }
    if let Some(quote_byte @ (b'"' | b'\'')) = val_start.as_bytes().first().copied() {
        let body = val_start.get(1..)?;
        return Some(scan_plain_quote_status(
            body,
            quote_byte,
            consumed.saturating_add(1),
        ));
    }

    // JSON container value (`{...}` or `[...]`).
    if val_start.starts_with('{') || val_start.starts_with('[') {
        return Some(
            super::balanced_json_container_len(val_start).map_or(ClauseStatus::Open, |len| {
                ClauseStatus::Closed(consumed.saturating_add(len))
            }),
        );
    }

    // Multi-word headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`) stay
    // open until newline or JSON container boundary `}`/`]` (and for Authorization, `,`/`;` when
    // outside structured auth params? Keeping open until `}`/`]`/`\n` is strictly fail-closed).
    if matches!(
        key,
        "authorization"
            | "proxy-authorization"
            | "proxyauthorization"
            | "cookie"
            | "set-cookie"
            | "set_cookie"
            | "setcookie"
    ) {
        if let Some(end_rel) = val_start.find(['}', ']']) {
            return Some(ClauseStatus::Closed(consumed.saturating_add(end_rel)));
        }
        return Some(ClauseStatus::Open);
    }

    // Unquoted scalar token value: stays open if the token reaches the end of `text`.
    let token_len = super::take_token_len_allowing_sentinel(val_start);
    if consumed.saturating_add(token_len) >= text.len() {
        Some(ClauseStatus::Open)
    } else {
        Some(ClauseStatus::Closed(consumed.saturating_add(token_len)))
    }
}

fn scan_plain_quote_status(body: &str, quote_byte: u8, prefix_len: usize) -> ClauseStatus {
    let bytes = body.as_bytes();
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == quote_byte {
            return ClauseStatus::Closed(prefix_len.saturating_add(idx).saturating_add(1));
        }
        if byte == b'\\' {
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    ClauseStatus::Open
}

fn scan_escaped_quote_status(body: &str, quote_byte: u8, prefix_len: usize) -> ClauseStatus {
    let bytes = body.as_bytes();
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte == b'\\' {
            if bytes.get(idx.saturating_add(1)) == Some(&quote_byte) {
                return ClauseStatus::Closed(prefix_len.saturating_add(idx).saturating_add(2));
            }
            idx = idx.saturating_add(2);
            continue;
        }
        idx = idx.saturating_add(1);
    }
    ClauseStatus::Open
}

fn inspect_auth_scheme_tail(text: &str, prev_byte: Option<u8>) -> Option<ClauseStatus> {
    if prev_byte.is_some_and(|prev| prev.is_ascii_alphanumeric() || matches!(prev, b'-' | b'_')) {
        return None;
    }
    let scheme_len = if text.len() >= 6 && text.get(..6)?.eq_ignore_ascii_case("bearer") {
        6
    } else if text.len() >= 5 && text.get(..5)?.eq_ignore_ascii_case("basic") {
        5
    } else {
        return None;
    };
    let after_scheme = text.get(scheme_len..)?;
    if after_scheme.is_empty() {
        return Some(ClauseStatus::Open);
    }
    let trimmed = after_scheme.trim_start_matches([' ', '\t']);
    let ws_len = after_scheme.len().saturating_sub(trimmed.len());
    if ws_len == 0 {
        return None;
    }
    let prefix_len = scheme_len.saturating_add(ws_len);
    if trimmed.is_empty() {
        return Some(ClauseStatus::Open);
    }
    let token_len = super::take_token_len_allowing_sentinel(trimmed);
    if prefix_len.saturating_add(token_len) >= text.len() {
        Some(ClauseStatus::Open)
    } else {
        Some(ClauseStatus::Closed(prefix_len.saturating_add(token_len)))
    }
}

fn inspect_known_prefix_tail(text: &str) -> Option<ClauseStatus> {
    for &prefix in KNOWN_SECRET_PREFIXES {
        if text.starts_with(prefix) {
            let token_len = super::take_token_len(text);
            if token_len >= text.len() {
                return Some(ClauseStatus::Open);
            }
            return Some(ClauseStatus::Closed(token_len));
        }
    }
    None
}

/// Hold back a trailing partial word/identifier at the end of `line` ONLY if it could be a strict
/// prefix of a known secret prefix, `Bearer`/`Basic`, or a sensitive key name (including camelCase
/// suffixes such as `dbPass` -> `dbPassword`).
fn find_trailing_candidate_start(line: &str) -> usize {
    // Strip trailing horizontal whitespace and closing quotes (e.g. `"api_key" ` before `:`).
    let mut end = line.len();
    for (idx, ch) in line.char_indices().rev() {
        if matches!(ch, ' ' | '\t' | '"' | '\'' | '\\') {
            end = idx;
        } else {
            break;
        }
    }
    let trimmed = line.get(..end).unwrap_or_default();
    if trimmed.is_empty() {
        return line.len();
    }

    // Find start of the trailing identifier/token segment.
    let mut tok_start = 0usize;
    for (idx, ch) in trimmed.char_indices().rev() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')) {
            tok_start = idx.saturating_add(ch.len_utf8());
            break;
        }
    }
    let token = trimmed.get(tok_start..).unwrap_or_default();
    if token.is_empty() {
        return line.len();
    }

    // Check full token against known secret prefixes, auth schemes, and sensitive key prefixes.
    if is_secret_token_or_key_prefix(token) {
        return tok_start;
    }

    // Also check camelCase suffixes inside the trailing token (e.g. `dbPass` -> `Pass`).
    let bytes = token.as_bytes();
    for idx in 1..bytes.len() {
        let prev = bytes.get(idx.saturating_sub(1)).copied().unwrap_or(0);
        let curr = bytes.get(idx).copied().unwrap_or(0);
        if (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && curr.is_ascii_uppercase() {
            if let Some(suffix) = token.get(idx..) {
                if is_sensitive_key_prefix(suffix) {
                    return tok_start.saturating_add(idx);
                }
            }
        }
    }

    line.len()
}

fn is_secret_token_or_key_prefix(token: &str) -> bool {
    if KNOWN_SECRET_PREFIXES
        .iter()
        .any(|prefix| prefix.starts_with(token) || token.starts_with(prefix))
    {
        return true;
    }
    let lower = token.to_ascii_lowercase();
    if "bearer".starts_with(&lower) || "basic".starts_with(&lower) {
        return true;
    }
    is_sensitive_key_prefix(&lower)
}

fn is_sensitive_key_prefix(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    SENSITIVE_FIELD_NAMES
        .iter()
        .any(|key| key.starts_with(&lower))
}

#[cfg(test)]
mod tests {
    use oms_security_runtime::{DEFAULT_MAX_PATTERN_BYTES, ProtectedSecret};

    use super::*;

    #[test]
    fn single_char_chunking_scrubs_pem_after_cert_bearer_basic_url_prefix_and_literal_prefix() {
        let literal_prefix = "org-prefix-1";
        let literal_redactor = StreamingLiteralRedactor::new(
            vec![ProtectedSecret::new(
                "prefix-token",
                literal_prefix.as_bytes().to_vec(),
                RPC_REDACTION_SENTINEL.as_bytes().to_vec(),
            )],
            DEFAULT_MAX_PATTERN_BYTES,
        )
        .unwrap();

        let payload = concat!(
            "ok 🚀 -----BEGIN CERTIFICATE----- -----BEGIN RSA PRIVATE KEY-----\n",
            "PEM_SECRET_BODY_123456\n",
            "-----END RSA PRIVATE KEY-----\n",
            "Bearer org-prefix-1_ROTATED_JWT_SECRET_999\n",
            "Basic dXNlcjpwYXNzOTk=\n",
            "postgres://admin:UrlPass88@db.internal:5432/prod\n",
            "sk-proj-SingleCharSecret0123456789\n",
            r#"{"dbPassword":"CamelSingleChar99","estimatedTokens":7}"#,
            "\nCookie: sid=cookie_single_char_55; theme=dark\n"
        );

        let mut stream = StreamingDeltaRedactor::new(literal_redactor);
        let mut emitted = String::new();
        for ch in payload.chars() {
            let mut buf = [0u8; 4];
            let piece = ch.encode_utf8(&mut buf);
            emitted.push_str(&stream.push_chunk(piece));
        }
        emitted.push_str(&stream.finish());

        for forbidden in [
            "PEM_SECRET_BODY_123456",
            "org-prefix-1",
            "ROTATED_JWT_SECRET_999",
            "dXNlcjpwYXNzOTk=",
            "UrlPass88",
            "SingleCharSecret0123456789",
            "CamelSingleChar99",
            "cookie_single_char_55",
        ] {
            assert!(
                !emitted.contains(forbidden),
                "1-char streaming leaked `{forbidden}` in:\n{emitted}"
            );
        }
        assert!(emitted.contains("ok 🚀"));
        assert!(emitted.contains(r#""estimatedTokens":7"#));
        assert!(emitted.contains(RPC_REDACTION_SENTINEL));
    }
}
