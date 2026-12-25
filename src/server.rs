//! Async bidirectional JSON-line [`RpcServer`] over arbitrary `AsyncBufRead` / `AsyncWrite`.

mod dispatch;
mod line_io;

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use oms_contracts::SessionId;
use tokio::{
    io::{AsyncBufRead, AsyncWrite},
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    task::JoinSet,
};

use self::line_io::{
    InboundLine, OutboundWire, parse_inbound_frame, read_bounded_line, write_lines_loop,
};
use crate::{
    bridge::{HostToolRegistry, HostUriRegistry, ReverseRpcBridge, ReverseRpcTransport},
    error::{
        DEFAULT_DIALOG_TIMEOUT, DEFAULT_REVERSE_RPC_TIMEOUT, MAX_ALLOWED_RPC_LINE_BYTES,
        MAX_RPC_LINE_BYTES, MAX_RPC_OUTBOUND_QUEUE, MIN_ALLOWED_RPC_LINE_BYTES, RpcError,
        RpcErrorBody, RpcErrorCode,
    },
    host::{RpcContext, RpcRuntimeHost},
    protocol::{RpcFrame, RpcResponse},
    redaction::RpcSecretRedactor,
    security::{DialogBroker, RpcEventEmitter, RpcPermissionGate, RpcPermissionPolicy},
};

/// Configuration governing [`RpcServer`] framing bounds, timeouts, permissions, and redaction.
#[derive(Debug, Clone)]
pub struct RpcServerConfig {
    /// Hard maximum JSON-line frame size in bytes (clamped within
    /// `[MIN_ALLOWED_RPC_LINE_BYTES, MAX_ALLOWED_RPC_LINE_BYTES]`, `CS-37`).
    pub max_line_bytes: usize,
    /// Timeout awaiting reverse RPC replies (`host_tool.invoke`, `uri.read`, `uri.write`).
    pub reverse_rpc_timeout: Duration,
    /// Timeout awaiting non-security UI dialog replies (`dialog.respond`).
    pub dialog_timeout: Duration,
    /// Fail-closed `R16` permission policy governing [`RpcPermissionGate`].
    pub permission_policy: RpcPermissionPolicy,
    /// Secret redactor scrubbing all outbound frames (`CS-56`).
    pub redactor: RpcSecretRedactor,
}

impl Default for RpcServerConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: MAX_RPC_LINE_BYTES,
            reverse_rpc_timeout: DEFAULT_REVERSE_RPC_TIMEOUT,
            dialog_timeout: DEFAULT_DIALOG_TIMEOUT,
            permission_policy: RpcPermissionPolicy::default(),
            redactor: RpcSecretRedactor::empty(),
        }
    }
}

impl RpcServerConfig {
    /// Set a custom bounded `max_line_bytes` (validated against protocol ceilings).
    pub fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Result<Self, RpcError> {
        if !(MIN_ALLOWED_RPC_LINE_BYTES..=MAX_ALLOWED_RPC_LINE_BYTES).contains(&max_line_bytes) {
            return Err(RpcError::invalid_params(format!(
                "`max_line_bytes` ({max_line_bytes}) must be within {MIN_ALLOWED_RPC_LINE_BYTES}..={MAX_ALLOWED_RPC_LINE_BYTES}"
            )));
        }
        self.max_line_bytes = max_line_bytes;
        Ok(self)
    }

    /// Attach a custom [`RpcSecretRedactor`] (e.g. sharing a live `StreamingLiteralRedactor`
    /// with `oms-runtime`).
    pub fn with_redactor(mut self, redactor: RpcSecretRedactor) -> Self {
        self.redactor = redactor;
        self
    }

    /// Override the `R16` [`RpcPermissionPolicy`].
    pub fn with_permission_policy(mut self, permission_policy: RpcPermissionPolicy) -> Self {
        self.permission_policy = permission_policy;
        self
    }

    /// Override the reverse RPC callback timeout.
    pub const fn with_reverse_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.reverse_rpc_timeout = timeout;
        self
    }

    /// Override the non-security dialog timeout.
    pub const fn with_dialog_timeout(mut self, timeout: Duration) -> Self {
        self.dialog_timeout = timeout;
        self
    }

    fn effective_max_line_bytes(&self) -> usize {
        self.max_line_bytes
            .clamp(MIN_ALLOWED_RPC_LINE_BYTES, MAX_ALLOWED_RPC_LINE_BYTES)
    }
}

/// Reference-counted active turn slot tracked per session key so concurrent turn and
/// streaming-behavior prompt tasks keep the session busy until every in-flight task completes.
struct TurnSlot {
    active_tasks: AtomicUsize,
}

impl TurnSlot {
    const fn new() -> Self {
        Self {
            active_tasks: AtomicUsize::new(0),
        }
    }

    fn acquire(self: &Arc<Self>) -> Result<TurnSlotGuard, RpcError> {
        self.active_tasks
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_add(1)
            })
            .map_err(|_| RpcError::limit_exceeded("active turn counter overflowed"))?;
        Ok(TurnSlotGuard {
            slot: Arc::clone(self),
        })
    }

    fn is_finished(&self) -> bool {
        self.active_tasks.load(Ordering::Acquire) == 0
    }

    fn is_sole_active(&self) -> bool {
        self.active_tasks.load(Ordering::Acquire) == 1
    }

    fn release(&self) {
        let _previous =
            self.active_tasks
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    count.checked_sub(1)
                });
    }
}

struct TurnSlotGuard {
    slot: Arc<TurnSlot>,
}

impl TurnSlotGuard {
    fn is_sole_active(&self) -> bool {
        self.slot.is_sole_active()
    }
}

impl Drop for TurnSlotGuard {
    fn drop(&mut self) {
        self.slot.release();
    }
}

/// Headless JSON-line embedding RPC server (`--mode rpc`) over arbitrary `AsyncBufRead + AsyncWrite`.
///
/// Isolates the outbound stream strictly for redacted JSON-line frames, correlates requests by
/// [`crate::RpcRequestId`], dispatches reverse host tool/URI callbacks concurrently while turns
/// run, enforces `R16` permission/dialog isolation, and shuts down cleanly on EOF.
pub struct RpcServer<H: RpcRuntimeHost> {
    host: Arc<H>,
    config: RpcServerConfig,
}

impl<H: RpcRuntimeHost> RpcServer<H> {
    /// Construct a new [`RpcServer`] with default configuration.
    pub fn new(host: Arc<H>) -> Self {
        Self::with_config(host, RpcServerConfig::default())
    }

    /// Construct a new [`RpcServer`] with explicit [`RpcServerConfig`].
    pub fn with_config(host: Arc<H>, config: RpcServerConfig) -> Self {
        Self { host, config }
    }

    /// Borrow the configured [`RpcServerConfig`].
    pub const fn config(&self) -> &RpcServerConfig {
        &self.config
    }

    /// Serve bidirectional JSON-line RPC frames from `reader` until EOF or writer termination,
    /// emitting redacted responses, events, and reverse RPC callbacks strictly to `writer`.
    ///
    /// On clean stdin EOF:
    /// 1. Pending reverse RPC calls (`host_tool.invoke`, `uri.read`, `uri.write`), pending
    ///    dialogs, and pending `R16` approvals are immediately closed fail-closed so no in-flight
    ///    task can hang waiting for a disconnected peer.
    /// 2. All spawned tasks (including pipelined turns that do not require further stdin input)
    ///    are awaited so their final events and responses flush before returning `Ok(())`.
    pub async fn serve<R, W>(&self, reader: R, writer: W) -> Result<(), RpcError>
    where
        R: AsyncBufRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send + 'static,
        H: 'static,
    {
        let max_line_bytes = self.config.effective_max_line_bytes();
        let (out_tx, out_rx) = mpsc::channel::<String>(MAX_RPC_OUTBOUND_QUEUE);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let writer_task = tokio::spawn(write_lines_loop(writer, out_rx, stop_rx));

        let mut session =
            ServerSession::new(Arc::clone(&self.host), &self.config, out_tx, max_line_bytes);
        let read_result = session.run_read_loop(reader).await;

        // Peer will send no more frames: fail-closed any waiter blocked on stdin input.
        session.close_pending_waiters("RPC peer closed input stream (EOF)");

        let mut tasks = session.take_tasks();
        if read_result.is_ok() {
            tokio::select! {
                () = session.wire.closed() => {
                    tasks.shutdown().await;
                }
                () = drain_task_set(&mut tasks) => {}
            }
            if !session.wire.is_closed() {
                session.wire.flush_all_deltas().await;
            }
        } else {
            tasks.shutdown().await;
        }

        // Release all outbound senders so the writer flushes every queued frame and exits cleanly.
        drop(session);
        drop(stop_tx);

        let writer_result = writer_task
            .await
            .map_err(|error| RpcError::Io(format!("RPC writer task panicked: {error}")))?;
        writer_result?;
        read_result
    }
}

/// Live connection state owned by a single [`RpcServer::serve`] invocation.
struct ServerSession<H: RpcRuntimeHost> {
    host: Arc<H>,
    max_line_bytes: usize,
    wire: Arc<OutboundWire>,
    tool_registry: Arc<HostToolRegistry>,
    tool_registry_op_lock: Arc<AsyncMutex<()>>,
    uri_registry: Arc<HostUriRegistry>,
    uri_registry_op_lock: Arc<AsyncMutex<()>>,
    reverse_bridge: Arc<ReverseRpcBridge>,
    dialog_broker: Arc<DialogBroker>,
    permission_gate: Arc<RpcPermissionGate>,
    ctx: RpcContext,
    fallback_active_session: Arc<Mutex<SessionId>>,
    active_turns: Arc<Mutex<BTreeMap<SessionId, Arc<TurnSlot>>>>,
    tasks: JoinSet<()>,
}

impl<H: RpcRuntimeHost + 'static> ServerSession<H> {
    fn new(
        host: Arc<H>,
        config: &RpcServerConfig,
        out_tx: mpsc::Sender<String>,
        max_line_bytes: usize,
    ) -> Self {
        let wire = Arc::new(OutboundWire::new(
            out_tx,
            config.redactor.clone(),
            max_line_bytes,
        ));
        let tool_registry = Arc::new(HostToolRegistry::new());
        let uri_registry = Arc::new(HostUriRegistry::new());
        let reverse_bridge = Arc::new(ReverseRpcBridge::new(
            Arc::clone(&wire) as Arc<dyn ReverseRpcTransport>,
            Arc::clone(&wire) as Arc<dyn RpcEventEmitter>,
            Arc::clone(&tool_registry),
            Arc::clone(&uri_registry),
            config.reverse_rpc_timeout,
        ));
        let dialog_broker = Arc::new(DialogBroker::with_timeout(
            Arc::clone(&wire) as Arc<dyn RpcEventEmitter>,
            config.dialog_timeout,
        ));
        let permission_gate = Arc::new(RpcPermissionGate::new(
            Arc::clone(&wire) as Arc<dyn RpcEventEmitter>,
            config.permission_policy.clone(),
        ));
        let ctx = RpcContext::new(
            Arc::clone(&wire) as Arc<dyn RpcEventEmitter>,
            Arc::clone(&reverse_bridge),
            Arc::clone(&tool_registry),
            Arc::clone(&uri_registry),
            Arc::clone(&dialog_broker),
            Arc::clone(&permission_gate),
            config.redactor.clone(),
        );
        Self {
            host,
            max_line_bytes,
            wire,
            tool_registry,
            tool_registry_op_lock: Arc::new(AsyncMutex::new(())),
            uri_registry,
            uri_registry_op_lock: Arc::new(AsyncMutex::new(())),
            reverse_bridge,
            dialog_broker,
            permission_gate,
            ctx,
            fallback_active_session: Arc::new(Mutex::new(SessionId::initial())),
            active_turns: Arc::new(Mutex::new(BTreeMap::new())),
            tasks: JoinSet::new(),
        }
    }

    fn close_pending_waiters(&self, reason: &str) {
        self.reverse_bridge.close(reason);
        self.dialog_broker.close(reason);
        self.permission_gate.close(reason);
    }

    fn take_tasks(&mut self) -> JoinSet<()> {
        std::mem::take(&mut self.tasks)
    }

    pub(super) fn reap_finished_tasks(&mut self) {
        while self.tasks.try_join_next().is_some() {}
        self.active_turns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, slot| !slot.is_finished());
    }

    async fn run_read_loop<R: AsyncBufRead + Unpin + Send>(
        &mut self,
        mut reader: R,
    ) -> Result<(), RpcError> {
        loop {
            let inbound = tokio::select! {
                () = self.wire.closed() => return Ok(()),
                result = read_bounded_line(&mut reader, self.max_line_bytes) => result?,
            };
            let line = match inbound {
                InboundLine::Line(line) => line,
                InboundLine::Rejected(error) => {
                    self.wire
                        .send_response(RpcResponse::err(None, "frame", error.to_wire_body()))
                        .await?;
                    continue;
                }
                InboundLine::EndOfInput => return Ok(()),
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let frame = match parse_inbound_frame(trimmed) {
                Ok(frame) => frame,
                Err(error_response) => {
                    self.wire.send_response(*error_response).await?;
                    continue;
                }
            };

            self.reap_finished_tasks();

            match frame {
                RpcFrame::Response(response) => {
                    match self.reverse_bridge.handle_host_response(response) {
                        Ok(true) => {}
                        Ok(false) => {
                            self.wire
                                .send_response(RpcResponse::err(
                                    None,
                                    "reverse_response",
                                    RpcErrorBody::new(
                                        RpcErrorCode::NotFound,
                                        "received reverse RPC response with unknown correlation id",
                                    ),
                                ))
                                .await?;
                        }
                        Err(error) => {
                            self.wire
                                .send_response(RpcResponse::err(
                                    None,
                                    "reverse_response",
                                    error.to_wire_body(),
                                ))
                                .await?;
                        }
                    }
                }
                RpcFrame::Event(_) => {
                    self.wire
                        .send_response(RpcResponse::err(
                            None,
                            "event",
                            RpcErrorBody::new(
                                RpcErrorCode::InvalidRequest,
                                "inbound `event` frames from client are not accepted",
                            ),
                        ))
                        .await?;
                }
                RpcFrame::Request(request) => {
                    self.dispatch_request(request).await?;
                }
            }
        }
    }
}

async fn drain_task_set(tasks: &mut JoinSet<()>) {
    while tasks.join_next().await.is_some() {}
}
