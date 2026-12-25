//! Bounded newline-delimited JSON framing (`CS-37`), outbound secret redaction (`CS-56`),
//! event filtering, and serialized async stream writing.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{RunId, SessionId, TurnId};
use oms_security_runtime::StreamingLiteralRedactor;
use serde_json::Value;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

use crate::{
    bridge::ReverseRpcTransport,
    error::{
        MAX_ACTIVE_DELTA_STREAMS, MAX_EVENT_FILTER_NAMES, MAX_RPC_METHOD_LEN, RpcError,
        RpcErrorBody, RpcErrorCode,
    },
    protocol::{
        ErrorEvent, RpcEvent, RpcEventPayload, RpcFrame, RpcRequest, RpcResponse, TextDeltaEvent,
        ThinkingDeltaEvent,
    },
    redaction::{RPC_REDACTION_SENTINEL, RpcSecretRedactor},
    security::RpcEventEmitter,
};

/// Sanitize an untrusted method name before echoing it on an error or overflow response (`CS-37`).
pub(super) fn sanitize_error_method(raw: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= MAX_RPC_METHOD_LEN
        && !raw.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
    {
        return raw.to_owned();
    }
    "invalid_method".to_owned()
}

/// Result of reading one physical line from the inbound RPC stream.
#[derive(Debug, PartialEq)]
pub(super) enum InboundLine {
    /// Valid UTF-8 line within `max_line_bytes`.
    Line(String),
    /// Oversized or non-UTF-8 line; subsequent lines remain readable.
    Rejected(RpcError),
    /// Stream reached clean EOF.
    EndOfInput,
}

/// Read one newline-delimited frame without ever buffering more than `max_bytes` in memory (`CS-37`).
pub(super) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<InboundLine, RpcError> {
    let mut line = Vec::new();
    let mut size = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| RpcError::Io(error.to_string()))?;
        if available.is_empty() {
            break;
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let take = newline_pos.map_or(available.len(), |pos| pos.saturating_add(1));
        size = size.saturating_add(take);
        if size > max_bytes {
            line.clear();
        } else if let Some(slice) = available.get(..take) {
            line.extend_from_slice(slice);
        }
        reader.consume(take);
        if newline_pos.is_some() {
            break;
        }
    }

    if size == 0 {
        return Ok(InboundLine::EndOfInput);
    }
    if size > max_bytes {
        return Ok(InboundLine::Rejected(RpcError::FrameTooLarge {
            size,
            max: max_bytes,
        }));
    }
    match String::from_utf8(line) {
        Ok(text) => Ok(InboundLine::Line(text)),
        Err(error) => Ok(InboundLine::Rejected(RpcError::ParseError(format!(
            "non-UTF-8 JSON-line frame: {error}"
        )))),
    }
}

/// Parse one trimmed inbound JSON-line into a typed [`RpcFrame`].
///
/// Rejects unknown frame types, non-object JSON, and invalid envelopes fail-closed (`CS-34`).
pub(super) fn parse_inbound_frame(trimmed: &str) -> Result<RpcFrame, Box<RpcResponse>> {
    match serde_json::from_str::<RpcFrame>(trimmed) {
        Ok(frame) => Ok(frame),
        Err(parse_err) => {
            let Ok(raw_value) = serde_json::from_str::<Value>(trimmed) else {
                return Err(Box::new(RpcResponse::err(
                    None,
                    "parse",
                    RpcErrorBody::new(
                        RpcErrorCode::ParseError,
                        format!("invalid JSON frame: {parse_err}"),
                    ),
                )));
            };
            let id = raw_value
                .get("id")
                .and_then(|raw_id| serde_json::from_value(raw_id.clone()).ok());
            let method = raw_value
                .get("method")
                .and_then(Value::as_str)
                .map_or_else(|| "unknown".to_owned(), sanitize_error_method);
            Err(Box::new(RpcResponse::err(
                id,
                method,
                RpcErrorBody::new(
                    RpcErrorCode::InvalidRequest,
                    format!("invalid RPC frame: {parse_err}"),
                ),
            )))
        }
    }
}

/// Serialized async writer task draining queued JSON-line frames until shutdown.
pub(super) async fn write_lines_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut queue: mpsc::Receiver<String>,
    mut stop_signal: oneshot::Receiver<()>,
) -> Result<(), RpcError> {
    let mut open = true;
    loop {
        let next_line = tokio::select! {
            biased;
            _ = &mut stop_signal, if open => {
                open = false;
                queue.close();
                continue;
            }
            item = queue.recv() => item,
        };
        let Some(line) = next_line else {
            return Ok(());
        };
        writer
            .write_all(line.as_bytes())
            .await
            .map_err(|error| RpcError::Io(error.to_string()))?;
        writer
            .flush()
            .await
            .map_err(|error| RpcError::Io(error.to_string()))?;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum DeltaStreamKind {
    Thinking,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DeltaStreamKey {
    session_id: Option<SessionId>,
    turn_id: TurnId,
    kind: DeltaStreamKind,
}

struct ActiveDeltaStream {
    redactor: StreamingLiteralRedactor,
    run_id: Option<RunId>,
    utf8_tail: Vec<u8>,
}

/// Shared outbound wire sink applying secret redaction (`CS-56`), streaming delta redaction,
/// event filtering, monotonic sequencing (`CS-36`), and line-size enforcement (`CS-37`).
pub(super) struct OutboundWire {
    tx: mpsc::Sender<String>,
    redactor: RpcSecretRedactor,
    max_line_bytes: usize,
    event_seq: AtomicU64,
    event_filter: Mutex<Option<BTreeSet<String>>>,
    delta_streams: Mutex<BTreeMap<DeltaStreamKey, ActiveDeltaStream>>,
}

impl OutboundWire {
    pub(super) fn new(
        tx: mpsc::Sender<String>,
        redactor: RpcSecretRedactor,
        max_line_bytes: usize,
    ) -> Self {
        Self {
            tx,
            redactor,
            max_line_bytes,
            event_seq: AtomicU64::new(1),
            event_filter: Mutex::new(None),
            delta_streams: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub(super) async fn closed(&self) {
        self.tx.closed().await;
    }

    /// Flush any held-back streaming delta buffers on clean shutdown so trailing non-secret text
    /// is never silently dropped if a turn ended without emitting `turn.end`.
    pub(super) async fn flush_all_deltas(&self) {
        let keys: Vec<(Option<SessionId>, TurnId)> = {
            let streams = self.lock_deltas();
            let mut seen = BTreeSet::new();
            for key in streams.keys() {
                seen.insert((key.session_id, key.turn_id));
            }
            seen.into_iter().collect()
        };
        for (session_id, turn_id) in keys {
            if self.flush_turn_deltas(session_id, turn_id).await.is_err() {
                break;
            }
        }
    }

    /// Update the active event allowlist (`rpc.event_filter`), bounding list length (`CS-37`).
    pub(super) fn set_event_filter(
        &self,
        events: Option<Vec<String>>,
    ) -> Result<Option<Vec<String>>, RpcError> {
        let normalized = match events {
            None => None,
            Some(list) => {
                if list.len() > MAX_EVENT_FILTER_NAMES {
                    return Err(RpcError::limit_exceeded(format!(
                        "event filter length {} exceeds maximum {MAX_EVENT_FILTER_NAMES}",
                        list.len()
                    )));
                }
                let mut set = BTreeSet::new();
                for name in list {
                    let trimmed = name.trim();
                    if trimmed.is_empty() || trimmed.len() > 64 {
                        return Err(RpcError::invalid_params(format!(
                            "invalid event filter name `{name}`"
                        )));
                    }
                    set.insert(trimmed.to_owned());
                }
                Some(set)
            }
        };
        let mut guard = self.lock_filter();
        (*guard).clone_from(&normalized);
        Ok(normalized.map(|set| set.into_iter().collect()))
    }

    /// Send a redacted [`RpcResponse`] enforcing `max_line_bytes`.
    pub(super) async fn send_response(&self, mut response: RpcResponse) -> Result<(), RpcError> {
        if response.ok && response.method == "config.set" {
            if let Some(Value::Object(ref mut map)) = response.result {
                if let Some(key) = map.get("key").and_then(Value::as_str).map(str::to_owned) {
                    if let Some(value) = map.get_mut("value") {
                        self.redactor.redact_keyed_value(&key, value);
                    }
                }
            }
        }
        let fallback_id = response.id.clone();
        let fallback_method = sanitize_error_method(&response.method);
        let frame = RpcFrame::Response(response);
        match self.encode_redacted_line(&frame) {
            Ok(line) => self.enqueue_line(line).await,
            Err(RpcError::FrameTooLarge { size, max }) => {
                let message = format!(
                    "outbound RPC response exceeded maximum line size ({size} > {max} bytes)"
                );
                let overflow = RpcFrame::Response(RpcResponse::err(
                    fallback_id,
                    fallback_method,
                    RpcErrorBody::new(RpcErrorCode::FrameTooLarge, message.clone()),
                ));
                match self.encode_redacted_line(&overflow) {
                    Ok(fallback_line) => self.enqueue_line(fallback_line).await,
                    Err(RpcError::FrameTooLarge { .. }) => {
                        let minimal = RpcFrame::Response(RpcResponse::err(
                            None,
                            "frame",
                            RpcErrorBody::new(RpcErrorCode::FrameTooLarge, message),
                        ));
                        let minimal_line = self.encode_redacted_line(&minimal)?;
                        self.enqueue_line(minimal_line).await
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Emit a sequenced, filtered, redacted [`RpcEventPayload`].
    pub(super) async fn send_event(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        // Handle streaming delta holdback and terminal turn flushing for chunk-split secrets.
        match payload {
            RpcEventPayload::TextDelta(delta) => {
                if let Some(safe_text) = self.filter_delta_chunk(
                    session_id,
                    delta.turn_id,
                    None,
                    DeltaStreamKind::Text,
                    &delta.delta,
                )? {
                    if !safe_text.is_empty() {
                        self.send_single_event(
                            session_id,
                            RpcEventPayload::TextDelta(TextDeltaEvent {
                                turn_id: delta.turn_id,
                                delta: safe_text,
                            }),
                        )
                        .await?;
                    }
                }
                return Ok(());
            }
            RpcEventPayload::ThinkingDelta(delta) => {
                if let Some(safe_text) = self.filter_delta_chunk(
                    session_id,
                    delta.turn_id,
                    Some(delta.run_id),
                    DeltaStreamKind::Thinking,
                    &delta.delta,
                )? {
                    if !safe_text.is_empty() {
                        self.send_single_event(
                            session_id,
                            RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                                run_id: delta.run_id,
                                turn_id: delta.turn_id,
                                delta: safe_text,
                            }),
                        )
                        .await?;
                    }
                }
                return Ok(());
            }
            RpcEventPayload::TurnEnd(ref end) => {
                self.flush_turn_deltas(session_id, end.turn_id).await?;
            }
            RpcEventPayload::Error(ref err) => {
                if let Some(turn_id) = err.turn_id {
                    self.flush_turn_deltas(session_id, turn_id).await?;
                }
            }
            RpcEventPayload::SessionReady(_)
            | RpcEventPayload::TurnStart(_)
            | RpcEventPayload::ToolStart(_)
            | RpcEventPayload::ToolProgress(_)
            | RpcEventPayload::ToolEnd(_)
            | RpcEventPayload::SubagentEvent(_)
            | RpcEventPayload::PermissionRequest(_)
            | RpcEventPayload::DialogRequest(_)
            | RpcEventPayload::HostToolCancel(_)
            | RpcEventPayload::UriCancel(_) => {}
        }

        self.send_single_event(session_id, payload).await
    }

    pub(super) async fn flush_turn_deltas(
        &self,
        session_id: Option<SessionId>,
        turn_id: TurnId,
    ) -> Result<(), RpcError> {
        let flushed = {
            let mut streams = self.lock_deltas();
            let mut out = Vec::new();
            for kind in [DeltaStreamKind::Thinking, DeltaStreamKind::Text] {
                let key = DeltaStreamKey {
                    session_id,
                    turn_id,
                    kind,
                };
                if let Some(mut stream) = streams.remove(&key) {
                    let tail_bytes = stream.redactor.finish();
                    stream.utf8_tail.extend_from_slice(&tail_bytes);
                    let remaining = String::from_utf8_lossy(&stream.utf8_tail).into_owned();
                    if !remaining.is_empty() {
                        out.push((kind, stream.run_id, remaining));
                    }
                }
            }
            out
        };

        for (kind, run_id, text) in flushed {
            let payload = match kind {
                DeltaStreamKind::Text => RpcEventPayload::TextDelta(TextDeltaEvent {
                    turn_id,
                    delta: text,
                }),
                DeltaStreamKind::Thinking => RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                    run_id: run_id.unwrap_or_else(RunId::initial),
                    turn_id,
                    delta: text,
                }),
            };
            self.send_single_event(session_id, payload).await?;
        }
        Ok(())
    }

    /// Flush and evict all active delta streams belonging to `session_id` provided `predicate`
    /// holds while the delta stream table lock is held.
    pub(super) async fn flush_session_deltas_if(
        &self,
        session_id: Option<SessionId>,
        predicate: impl FnOnce() -> bool,
    ) {
        let flushed = {
            let mut streams = self.lock_deltas();
            if !predicate() {
                return;
            }
            let matching_keys: Vec<DeltaStreamKey> = streams
                .keys()
                .copied()
                .filter(|key| key.session_id == session_id)
                .collect();
            let mut out = Vec::with_capacity(matching_keys.len());
            for key in matching_keys {
                if let Some(mut stream) = streams.remove(&key) {
                    let tail_bytes = stream.redactor.finish();
                    stream.utf8_tail.extend_from_slice(&tail_bytes);
                    let remaining = String::from_utf8_lossy(&stream.utf8_tail).into_owned();
                    if !remaining.is_empty() {
                        out.push((key, stream.run_id, remaining));
                    }
                }
            }
            out
        };

        for (key, run_id, text) in flushed {
            let payload = match key.kind {
                DeltaStreamKind::Text => RpcEventPayload::TextDelta(TextDeltaEvent {
                    turn_id: key.turn_id,
                    delta: text,
                }),
                DeltaStreamKind::Thinking => RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                    run_id: run_id.unwrap_or_else(RunId::initial),
                    turn_id: key.turn_id,
                    delta: text,
                }),
            };
            if self
                .send_single_event(key.session_id, payload)
                .await
                .is_err()
            {
                break;
            }
        }
    }

    fn filter_delta_chunk(
        &self,
        session_id: Option<SessionId>,
        turn_id: TurnId,
        run_id: Option<RunId>,
        kind: DeltaStreamKind,
        chunk: &str,
    ) -> Result<Option<String>, RpcError> {
        let Some(fresh_redactor) = self.redactor.fork_streaming() else {
            return Ok(Some(RPC_REDACTION_SENTINEL.to_owned()));
        };
        if fresh_redactor.max_holdback_bytes() == 0 {
            return Ok(Some(chunk.to_owned()));
        }
        let key = DeltaStreamKey {
            session_id,
            turn_id,
            kind,
        };
        let mut streams = self.lock_deltas();
        if !streams.contains_key(&key) && streams.len() >= MAX_ACTIVE_DELTA_STREAMS {
            return Err(RpcError::limit_exceeded(format!(
                "maximum concurrent active delta streams ({MAX_ACTIVE_DELTA_STREAMS}) reached"
            )));
        }
        let entry = streams.entry(key).or_insert_with(|| ActiveDeltaStream {
            redactor: fresh_redactor,
            run_id,
            utf8_tail: Vec::new(),
        });
        if entry.run_id.is_none() {
            entry.run_id = run_id;
        }
        let safe_bytes = entry.redactor.push_chunk(chunk.as_bytes());
        if safe_bytes.is_empty() {
            return Ok(None);
        }
        entry.utf8_tail.extend_from_slice(&safe_bytes);
        let emitted = take_valid_utf8_prefix(&mut entry.utf8_tail);
        if emitted.is_empty() {
            Ok(None)
        } else {
            Ok(Some(emitted))
        }
    }

    async fn send_single_event(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        if !self.allows_event(&payload) {
            return Ok(());
        }
        let requires_peer_reply = matches!(
            payload,
            RpcEventPayload::PermissionRequest(_) | RpcEventPayload::DialogRequest(_)
        );
        let seq = self.next_event_seq()?;
        let frame = RpcFrame::Event(RpcEvent::new(seq, session_id, payload));
        match self.encode_redacted_line(&frame) {
            Ok(line) => self.enqueue_line(line).await,
            Err(RpcError::FrameTooLarge { size, max }) => {
                let overflow_seq = self.next_event_seq()?;
                let fallback = RpcFrame::Event(RpcEvent::new(
                    overflow_seq,
                    session_id,
                    RpcEventPayload::Error(ErrorEvent {
                        code: RpcErrorCode::FrameTooLarge,
                        message: format!(
                            "outbound RPC event exceeded maximum line size ({size} > {max} bytes)"
                        ),
                        run_id: None,
                        turn_id: None,
                    }),
                ));
                let fallback_line = self.encode_redacted_line(&fallback)?;
                self.enqueue_line(fallback_line).await?;
                if requires_peer_reply {
                    return Err(RpcError::FrameTooLarge { size, max });
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn allows_event(&self, payload: &RpcEventPayload) -> bool {
        if payload.is_unfilterable() {
            return true;
        }
        let guard = self.lock_filter();
        guard
            .as_ref()
            .is_none_or(|allowlist| allowlist.contains(payload.event_name()))
    }

    fn next_event_seq(&self) -> Result<u64, RpcError> {
        self.event_seq
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            })
            .map_err(|_| RpcError::limit_exceeded("RPC event sequence counter overflowed"))
    }

    fn encode_redacted_line(&self, frame: &RpcFrame) -> Result<String, RpcError> {
        let mut value = serde_json::to_value(frame)
            .map_err(|error| RpcError::internal(format!("frame serialization failed: {error}")))?;
        self.redactor.redact_json(&mut value);
        let mut line = serde_json::to_string(&value)
            .map_err(|error| RpcError::internal(format!("JSON encoding failed: {error}")))?;
        line.push('\n');
        if line.len() > self.max_line_bytes {
            return Err(RpcError::FrameTooLarge {
                size: line.len(),
                max: self.max_line_bytes,
            });
        }
        Ok(line)
    }

    async fn enqueue_line(&self, line: String) -> Result<(), RpcError> {
        self.tx
            .send(line)
            .await
            .map_err(|_| RpcError::Io("RPC outbound writer channel closed".to_owned()))
    }

    fn lock_filter(&self) -> MutexGuard<'_, Option<BTreeSet<String>>> {
        self.event_filter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_deltas(&self) -> MutexGuard<'_, BTreeMap<DeltaStreamKey, ActiveDeltaStream>> {
        self.delta_streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl RpcEventEmitter for OutboundWire {
    async fn emit(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        self.send_event(session_id, payload).await
    }
}

#[async_trait]
impl ReverseRpcTransport for OutboundWire {
    async fn send_reverse_request(&self, request: RpcRequest) -> Result<(), RpcError> {
        let frame = RpcFrame::Request(request);
        let line = self.encode_redacted_line(&frame)?;
        self.enqueue_line(line).await
    }
}

fn take_valid_utf8_prefix(buf: &mut Vec<u8>) -> String {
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

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[tokio::test]
    async fn bounded_line_reader_rejects_oversized_and_non_utf8_lines_across_buffer_sizes() {
        let input = b"12345678\n123456789\n\xff\nlast".as_slice();
        for capacity in 1..=input.len() {
            let mut reader = BufReader::with_capacity(capacity, input);
            let mut observed = Vec::new();
            loop {
                match read_bounded_line(&mut reader, 9).await.unwrap() {
                    InboundLine::EndOfInput => break,
                    item => observed.push(item),
                }
            }
            let [first, oversized, non_utf8, last] = observed.as_slice() else {
                panic!("unexpected lines for capacity {capacity}: {observed:?}");
            };
            assert_eq!(*first, InboundLine::Line("12345678\n".to_owned()));
            assert_eq!(
                *oversized,
                InboundLine::Rejected(RpcError::FrameTooLarge { size: 10, max: 9 })
            );
            assert!(matches!(
                non_utf8,
                InboundLine::Rejected(RpcError::ParseError(_))
            ));
            assert_eq!(*last, InboundLine::Line("last".to_owned()));
        }
    }

    #[test]
    fn valid_utf8_prefix_preserves_multibyte_codepoints_split_across_chunks() {
        let emoji = "hi 🚀 done";
        let bytes = emoji.as_bytes();
        let mut buf = Vec::new();
        let mut assembled = String::new();
        for &byte in bytes {
            buf.push(byte);
            assembled.push_str(&take_valid_utf8_prefix(&mut buf));
        }
        assert_eq!(buf, Vec::<u8>::new());
        assert_eq!(assembled, emoji);
    }

    #[tokio::test]
    async fn worst_case_overflow_fallbacks_fit_within_min_allowed_line_bytes() {
        use crate::{error::MIN_ALLOWED_RPC_LINE_BYTES, ids::RpcRequestId};

        let (tx, mut rx) = mpsc::channel(8);
        let wire = OutboundWire::new(tx, RpcSecretRedactor::empty(), MIN_ALLOWED_RPC_LINE_BYTES);

        // Response with 128 quotes in `id` (256 JSON bytes) + huge `method` + huge payload.
        let escaped_id = RpcRequestId::new("\"".repeat(128)).unwrap();
        let huge_response = RpcResponse::ok(
            Some(escaped_id),
            "m".repeat(4096),
            serde_json::json!({ "blob": "x".repeat(4096) }),
        );
        wire.send_response(huge_response).await.unwrap();
        let resp_line = rx.recv().await.unwrap();
        assert!(
            resp_line.len() <= MIN_ALLOWED_RPC_LINE_BYTES,
            "fallback response ({} bytes) exceeded MIN_ALLOWED_RPC_LINE_BYTES ({MIN_ALLOWED_RPC_LINE_BYTES})",
            resp_line.len()
        );
        let parsed_resp: RpcFrame = serde_json::from_str(resp_line.trim()).unwrap();
        match parsed_resp {
            RpcFrame::Response(resp) => {
                assert!(!resp.ok);
                assert_eq!(resp.error.unwrap().code, RpcErrorCode::FrameTooLarge);
            }
            other => panic!("expected overflow response, got {other:?}"),
        }

        // Event overflow with u64::MAX seq and u64::MAX session_id.
        wire.event_seq.store(u64::MAX - 2, Ordering::Relaxed);
        wire.send_single_event(
            Some(SessionId::new(u64::MAX)),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id: TurnId::initial(),
                delta: "y".repeat(4096),
            }),
        )
        .await
        .unwrap();
        let event_line = rx.recv().await.unwrap();
        assert!(
            event_line.len() <= MIN_ALLOWED_RPC_LINE_BYTES,
            "fallback event ({} bytes) exceeded MIN_ALLOWED_RPC_LINE_BYTES ({MIN_ALLOWED_RPC_LINE_BYTES})",
            event_line.len()
        );
    }

    #[tokio::test]
    async fn delta_streams_enforces_max_active_delta_streams_cap_fail_closed() {
        let redactor = RpcSecretRedactor::empty();
        redactor
            .protect_literal("cap-test", "secret-delta-stream-token")
            .unwrap();
        let (tx, _rx) = mpsc::channel(1024);
        let wire = OutboundWire::new(tx, redactor, 16 * 1024);

        for turn_num in 1..=u64::try_from(MAX_ACTIVE_DELTA_STREAMS).unwrap() {
            wire.send_event(
                Some(SessionId::initial()),
                RpcEventPayload::TextDelta(TextDeltaEvent {
                    turn_id: TurnId::new(turn_num),
                    delta: "secret-delta".to_owned(),
                }),
            )
            .await
            .unwrap();
        }

        // One additional distinct un-flushed turn hits the explicit CS-37 cap.
        let overflow_turn = TurnId::new(u64::try_from(MAX_ACTIVE_DELTA_STREAMS).unwrap() + 1);
        let err = wire
            .send_event(
                Some(SessionId::initial()),
                RpcEventPayload::TextDelta(TextDeltaEvent {
                    turn_id: overflow_turn,
                    delta: "secret-delta".to_owned(),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), RpcErrorCode::LimitExceeded);
    }

    #[tokio::test]
    async fn oversized_permission_and_dialog_events_emit_error_and_propagate_frame_too_large() {
        use oms_contracts::ApprovalSeverity;

        use crate::{
            error::MIN_ALLOWED_RPC_LINE_BYTES,
            ids::{RpcApprovalId, RpcDialogId},
            protocol::{DialogRequestEvent, PermissionRequestEvent, RpcDialogKind},
        };

        let (tx, mut rx) = mpsc::channel(8);
        let wire = OutboundWire::new(tx, RpcSecretRedactor::empty(), MIN_ALLOWED_RPC_LINE_BYTES);

        let perm_err = wire
            .send_event(
                Some(SessionId::initial()),
                RpcEventPayload::PermissionRequest(PermissionRequestEvent {
                    approval_id: RpcApprovalId::new("appr-oversized").unwrap(),
                    tool_id: "fs.write".to_owned(),
                    summary: "x".repeat(MIN_ALLOWED_RPC_LINE_BYTES * 2),
                    severity: ApprovalSeverity::Low,
                    options: Vec::new(),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(perm_err.code(), RpcErrorCode::FrameTooLarge);

        let perm_wire_line = rx.recv().await.unwrap();
        let perm_frame: RpcFrame = serde_json::from_str(perm_wire_line.trim()).unwrap();
        match perm_frame {
            RpcFrame::Event(event) => match event.payload {
                RpcEventPayload::Error(err) => assert_eq!(err.code, RpcErrorCode::FrameTooLarge),
                other => panic!("expected Error(FrameTooLarge) event, got {other:?}"),
            },
            other => panic!("expected event frame, got {other:?}"),
        }

        let dlg_err = wire
            .send_event(
                Some(SessionId::initial()),
                RpcEventPayload::DialogRequest(DialogRequestEvent {
                    dialog_id: RpcDialogId::new("dlg-oversized").unwrap(),
                    kind: RpcDialogKind::Input,
                    title: "y".repeat(MIN_ALLOWED_RPC_LINE_BYTES * 2),
                    message: None,
                    options: Vec::new(),
                    placeholder: None,
                    timeout_ms: None,
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(dlg_err.code(), RpcErrorCode::FrameTooLarge);

        let dlg_wire_line = rx.recv().await.unwrap();
        let dlg_frame: RpcFrame = serde_json::from_str(dlg_wire_line.trim()).unwrap();
        match dlg_frame {
            RpcFrame::Event(event) => match event.payload {
                RpcEventPayload::Error(err) => assert_eq!(err.code, RpcErrorCode::FrameTooLarge),
                other => panic!("expected Error(FrameTooLarge) event, got {other:?}"),
            },
            other => panic!("expected event frame, got {other:?}"),
        }
    }
}
