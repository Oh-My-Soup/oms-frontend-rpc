//! Host-owned tool registry, host-owned URI scheme registry, and bidirectional reverse RPC
//! bridge (`host_tool.invoke`, `uri.read`, `uri.write`) with bounded concurrency, timeouts,
//! cancellation frames, and fail-closed EOF cleanup.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use tokio::sync::oneshot;

use crate::{
    error::{
        DEFAULT_REVERSE_RPC_TIMEOUT, MAX_HOST_TOOLS, MAX_HOST_URI_SCHEMES,
        MAX_PENDING_REVERSE_REQUESTS, RpcError, RpcErrorCode,
    },
    ids::{HostToolName, HostUriScheme, RpcRequestId},
    protocol::{
        HostCancelEvent, HostToolDefinition, HostToolInvokeParams, HostToolInvokeResult,
        HostUriReadParams, HostUriReadResult, HostUriSchemeDefinition, HostUriWriteParams,
        HostUriWriteResult, METHOD_HOST_TOOL_INVOKE, METHOD_URI_READ, METHOD_URI_WRITE,
        RpcEventPayload, RpcRequest, RpcResponse,
    },
    security::RpcEventEmitter,
};

/// Maximum description length accepted for a registered host tool or URI scheme (`CS-37`).
const MAX_HOST_DESCRIPTION_BYTES: usize = 8 * 1024;

/// Transport hook used by [`ReverseRpcBridge`] to emit outbound server-to-host [`RpcRequest`] frames.
#[async_trait]
pub trait ReverseRpcTransport: Send + Sync {
    /// Enqueue an outbound server-to-host [`RpcRequest`] frame.
    async fn send_reverse_request(&self, request: RpcRequest) -> Result<(), RpcError>;
}

/// Bounded registry tracking host-owned tools registered via `host_tool.register`.
#[derive(Debug, Default)]
pub struct HostToolRegistry {
    tools: Mutex<BTreeMap<HostToolName, HostToolDefinition>>,
}

impl HostToolRegistry {
    /// Construct an empty [`HostToolRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace host-owned tool definitions, enforcing [`MAX_HOST_TOOLS`] (`CS-37`).
    pub fn register(
        &self,
        definitions: Vec<HostToolDefinition>,
        replace: bool,
    ) -> Result<Vec<HostToolName>, RpcError> {
        let next = self.preview_register(definitions, replace)?;
        Ok(self.replace_all(next))
    }

    /// Unregister the listed tool names, returning the remaining sorted tool names.
    pub fn unregister(&self, names: &[HostToolName]) -> Vec<HostToolName> {
        let next = self.preview_unregister(names);
        self.replace_all(next)
    }

    /// Validate and compute the next tool map for `host_tool.register` without committing it yet.
    pub(crate) fn preview_register(
        &self,
        definitions: Vec<HostToolDefinition>,
        replace: bool,
    ) -> Result<BTreeMap<HostToolName, HostToolDefinition>, RpcError> {
        for definition in &definitions {
            validate_tool_definition(definition)?;
        }
        let guard = self.lock();
        let mut next = if replace {
            BTreeMap::new()
        } else {
            guard.clone()
        };
        for definition in definitions {
            if !next.contains_key(&definition.name) && next.len() >= MAX_HOST_TOOLS {
                return Err(RpcError::limit_exceeded(format!(
                    "cannot register more than {MAX_HOST_TOOLS} host tools"
                )));
            }
            next.insert(definition.name.clone(), definition);
        }
        Ok(next)
    }

    /// Compute the next tool map for `host_tool.unregister` without committing it yet.
    pub(crate) fn preview_unregister(
        &self,
        names: &[HostToolName],
    ) -> BTreeMap<HostToolName, HostToolDefinition> {
        let mut next = self.lock().clone();
        for name in names {
            next.remove(name);
        }
        next
    }

    /// Atomically commit a pre-validated tool map, returning sorted tool names.
    pub(crate) fn replace_all(
        &self,
        next: BTreeMap<HostToolName, HostToolDefinition>,
    ) -> Vec<HostToolName> {
        let mut guard = self.lock();
        *guard = next;
        guard.keys().cloned().collect()
    }

    /// Return all registered host tool definitions in deterministic order.
    pub fn list(&self) -> Vec<HostToolDefinition> {
        self.lock().values().cloned().collect()
    }

    /// Return `true` when `name` is currently registered.
    pub fn contains(&self, name: &HostToolName) -> bool {
        self.lock().contains_key(name)
    }

    /// Return the number of registered host tools.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Return `true` when no host tools are registered.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<HostToolName, HostToolDefinition>> {
        self.tools.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Bounded registry tracking host-owned URI schemes registered via `uri.register`.
#[derive(Debug, Default)]
pub struct HostUriRegistry {
    schemes: Mutex<BTreeMap<HostUriScheme, HostUriSchemeDefinition>>,
}

impl HostUriRegistry {
    /// Construct an empty [`HostUriRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace host-owned URI scheme definitions, enforcing [`MAX_HOST_URI_SCHEMES`].
    pub fn register(
        &self,
        definitions: Vec<HostUriSchemeDefinition>,
        replace: bool,
    ) -> Result<Vec<HostUriScheme>, RpcError> {
        let next = self.preview_register(definitions, replace)?;
        Ok(self.replace_all(next))
    }

    /// Unregister the listed URI schemes, returning remaining sorted scheme identifiers.
    pub fn unregister(&self, schemes: &[HostUriScheme]) -> Vec<HostUriScheme> {
        let next = self.preview_unregister(schemes);
        self.replace_all(next)
    }

    /// Validate and compute the next URI scheme map for `uri.register` without committing it yet.
    pub(crate) fn preview_register(
        &self,
        definitions: Vec<HostUriSchemeDefinition>,
        replace: bool,
    ) -> Result<BTreeMap<HostUriScheme, HostUriSchemeDefinition>, RpcError> {
        for definition in &definitions {
            if let Some(description) = &definition.description {
                if description.len() > MAX_HOST_DESCRIPTION_BYTES {
                    return Err(RpcError::invalid_params(format!(
                        "URI scheme `{}` description exceeds {MAX_HOST_DESCRIPTION_BYTES} bytes",
                        definition.scheme
                    )));
                }
            }
        }
        let guard = self.lock();
        let mut next = if replace {
            BTreeMap::new()
        } else {
            guard.clone()
        };
        for definition in definitions {
            if !next.contains_key(&definition.scheme) && next.len() >= MAX_HOST_URI_SCHEMES {
                return Err(RpcError::limit_exceeded(format!(
                    "cannot register more than {MAX_HOST_URI_SCHEMES} host URI schemes"
                )));
            }
            next.insert(definition.scheme.clone(), definition);
        }
        Ok(next)
    }

    /// Compute the next URI scheme map for `uri.unregister` without committing it yet.
    pub(crate) fn preview_unregister(
        &self,
        schemes: &[HostUriScheme],
    ) -> BTreeMap<HostUriScheme, HostUriSchemeDefinition> {
        let mut next = self.lock().clone();
        for scheme in schemes {
            next.remove(scheme);
        }
        next
    }

    /// Atomically commit a pre-validated URI scheme map, returning sorted scheme identifiers.
    pub(crate) fn replace_all(
        &self,
        next: BTreeMap<HostUriScheme, HostUriSchemeDefinition>,
    ) -> Vec<HostUriScheme> {
        let mut guard = self.lock();
        *guard = next;
        guard.keys().cloned().collect()
    }

    /// Return all registered scheme definitions in deterministic order.
    pub fn list(&self) -> Vec<HostUriSchemeDefinition> {
        self.lock().values().cloned().collect()
    }

    /// Look up a registered scheme definition.
    pub fn get(&self, scheme: &HostUriScheme) -> Option<HostUriSchemeDefinition> {
        self.lock().get(scheme).cloned()
    }

    /// Return the number of registered URI schemes.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Return `true` when no host URI schemes are registered.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<HostUriScheme, HostUriSchemeDefinition>> {
        self.schemes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct PendingReverseCall {
    expected_method: &'static str,
    sender: oneshot::Sender<Result<RpcResponse, RpcError>>,
}

#[derive(Default)]
struct ReverseBridgeState {
    closed_reason: Option<String>,
    pending: BTreeMap<RpcRequestId, PendingReverseCall>,
}

/// Bidirectional server-to-host reverse RPC dispatcher for `host_tool.invoke`, `uri.read`, and
/// `uri.write`.
pub struct ReverseRpcBridge {
    transport: Arc<dyn ReverseRpcTransport>,
    emitter: Arc<dyn RpcEventEmitter>,
    tool_registry: Arc<HostToolRegistry>,
    uri_registry: Arc<HostUriRegistry>,
    timeout: Duration,
    next_id: AtomicU64,
    state: Mutex<ReverseBridgeState>,
}

impl ReverseRpcBridge {
    /// Construct a new [`ReverseRpcBridge`].
    pub fn new(
        transport: Arc<dyn ReverseRpcTransport>,
        emitter: Arc<dyn RpcEventEmitter>,
        tool_registry: Arc<HostToolRegistry>,
        uri_registry: Arc<HostUriRegistry>,
        timeout: Duration,
    ) -> Self {
        Self {
            transport,
            emitter,
            tool_registry,
            uri_registry,
            timeout,
            next_id: AtomicU64::new(1),
            state: Mutex::new(ReverseBridgeState::default()),
        }
    }

    /// Construct with [`DEFAULT_REVERSE_RPC_TIMEOUT`].
    pub fn with_default_timeout(
        transport: Arc<dyn ReverseRpcTransport>,
        emitter: Arc<dyn RpcEventEmitter>,
        tool_registry: Arc<HostToolRegistry>,
        uri_registry: Arc<HostUriRegistry>,
    ) -> Self {
        Self::new(
            transport,
            emitter,
            tool_registry,
            uri_registry,
            DEFAULT_REVERSE_RPC_TIMEOUT,
        )
    }

    /// Invoke a registered host-owned tool over reverse RPC (`host_tool.invoke`).
    ///
    /// Fails closed if `params.name` is not registered, if the bridge is closed, or if the host
    /// fails to respond before the configured timeout.
    pub async fn invoke_host_tool(
        &self,
        params: HostToolInvokeParams,
    ) -> Result<HostToolInvokeResult, RpcError> {
        if !self.tool_registry.contains(&params.name) {
            return Err(RpcError::not_found(format!(
                "host tool `{}` is not registered",
                params.name
            )));
        }
        self.call_host(METHOD_HOST_TOOL_INVOKE, &params, CancelKind::HostTool)
            .await
    }

    /// Read a host-owned URI over reverse RPC (`uri.read`).
    ///
    /// Fails closed if the URI scheme is malformed, reserved, or not registered.
    pub async fn read_host_uri(
        &self,
        params: HostUriReadParams,
    ) -> Result<HostUriReadResult, RpcError> {
        let scheme = HostUriScheme::parse_from_uri(&params.uri)?;
        if self.uri_registry.get(&scheme).is_none() {
            return Err(RpcError::not_found(format!(
                "host URI scheme `{scheme}://` is not registered"
            )));
        }
        self.call_host(METHOD_URI_READ, &params, CancelKind::HostUri)
            .await
    }

    /// Write a host-owned URI over reverse RPC (`uri.write`).
    ///
    /// Fails closed if the scheme is not registered or was not registered with `writable = true`.
    pub async fn write_host_uri(
        &self,
        params: HostUriWriteParams,
    ) -> Result<HostUriWriteResult, RpcError> {
        let scheme = HostUriScheme::parse_from_uri(&params.uri)?;
        let Some(definition) = self.uri_registry.get(&scheme) else {
            return Err(RpcError::not_found(format!(
                "host URI scheme `{scheme}://` is not registered"
            )));
        };
        if !definition.writable {
            return Err(RpcError::permission_denied(format!(
                "host URI scheme `{scheme}://` is read-only"
            )));
        }
        self.call_host(METHOD_URI_WRITE, &params, CancelKind::HostUri)
            .await
    }

    /// Deliver an inbound host [`RpcResponse`] frame answering a pending reverse RPC request.
    ///
    /// Returns `Ok(true)` if the response matched an active reverse request, `Ok(false)` if no
    /// pending reverse request carries that correlation ID.
    pub fn handle_host_response(&self, response: RpcResponse) -> Result<bool, RpcError> {
        let Some(request_id) = response.id.clone() else {
            return Err(RpcError::invalid_request(
                "inbound reverse RPC response must include a correlation `id`",
            ));
        };
        let entry = {
            let mut state = self.lock_state();
            state.pending.remove(&request_id)
        };
        let Some(pending) = entry else {
            return Ok(false);
        };
        if !response.method.is_empty() && response.method != pending.expected_method {
            let mismatch = RpcError::invalid_request(format!(
                "reverse RPC response method `{}` did not match expected `{}`",
                response.method, pending.expected_method
            ));
            drop(pending.sender.send(Err(mismatch.clone())));
            return Err(mismatch);
        }
        drop(pending.sender.send(Ok(response)));
        Ok(true)
    }

    /// Reject all active and future reverse RPC callbacks when the peer disconnects (EOF).
    pub fn close(&self, reason: impl Into<String>) {
        let reason_text = reason.into();
        let entries: Vec<PendingReverseCall> = {
            let mut state = self.lock_state();
            if state.closed_reason.is_none() {
                state.closed_reason = Some(reason_text.clone());
            }
            let keys: Vec<RpcRequestId> = state.pending.keys().cloned().collect();
            let mut drained = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = state.pending.remove(&key) {
                    drained.push(entry);
                }
            }
            drained
        };
        for pending in entries {
            drop(
                pending
                    .sender
                    .send(Err(RpcError::cancelled(reason_text.clone()))),
            );
        }
    }

    /// Return the current number of pending reverse RPC calls.
    pub fn pending_count(&self) -> usize {
        self.lock_state().pending.len()
    }

    async fn call_host<P, R>(
        &self,
        method: &'static str,
        params: &P,
        cancel_kind: CancelKind,
    ) -> Result<R, RpcError>
    where
        P: serde::Serialize,
        R: DeserializeOwned,
    {
        let request_id = self.allocate_request_id()?;
        let request = RpcRequest::with_typed_params(request_id.clone(), method, params)?;
        let (tx, rx) = oneshot::channel::<Result<RpcResponse, RpcError>>();

        {
            let mut state = self.lock_state();
            if let Some(closed) = &state.closed_reason {
                return Err(RpcError::cancelled(format!(
                    "reverse RPC bridge closed: {closed}"
                )));
            }
            if state.pending.len() >= MAX_PENDING_REVERSE_REQUESTS {
                return Err(RpcError::limit_exceeded(format!(
                    "maximum concurrent reverse RPC requests ({MAX_PENDING_REVERSE_REQUESTS}) reached"
                )));
            }
            state.pending.insert(
                request_id.clone(),
                PendingReverseCall {
                    expected_method: method,
                    sender: tx,
                },
            );
        }
        let mut pending_guard = PendingReverseGuard {
            bridge: self,
            request_id: request_id.clone(),
            active: true,
        };

        self.transport.send_reverse_request(request).await?;

        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(Ok(response))) => {
                pending_guard.active = false;
                parse_host_response(method, response)
            }
            Ok(Ok(Err(error))) => {
                pending_guard.active = false;
                Err(error)
            }
            Ok(Err(_)) => {
                pending_guard.active = false;
                Err(RpcError::cancelled(format!(
                    "reverse RPC `{method}` channel closed before response"
                )))
            }
            Err(_) => {
                let _removed = self.lock_state().pending.remove(&request_id);
                pending_guard.active = false;
                let cancel_event = match cancel_kind {
                    CancelKind::HostTool => RpcEventPayload::HostToolCancel(HostCancelEvent {
                        target_request_id: request_id.clone(),
                    }),
                    CancelKind::HostUri => RpcEventPayload::UriCancel(HostCancelEvent {
                        target_request_id: request_id.clone(),
                    }),
                };
                drop(self.emitter.emit(None, cancel_event).await);
                Err(RpcError::timeout(format!(
                    "reverse RPC `{method}` ({request_id}) timed out"
                )))
            }
        }
    }

    fn allocate_request_id(&self) -> Result<RpcRequestId, RpcError> {
        let seq = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            });
        match seq {
            Ok(num) => RpcRequestId::new(format!("rev-{num}")),
            Err(_) => Err(RpcError::limit_exceeded(
                "reverse RPC request ID counter overflowed",
            )),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ReverseBridgeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct PendingReverseGuard<'a> {
    bridge: &'a ReverseRpcBridge,
    request_id: RpcRequestId,
    active: bool,
}

impl Drop for PendingReverseGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _removed = self.bridge.lock_state().pending.remove(&self.request_id);
        }
    }
}

#[derive(Clone, Copy)]
enum CancelKind {
    HostTool,
    HostUri,
}

fn parse_host_response<R: DeserializeOwned>(
    method: &str,
    response: RpcResponse,
) -> Result<R, RpcError> {
    if !response.ok {
        let error_body = response.error.unwrap_or_else(|| {
            crate::error::RpcErrorBody::new(
                RpcErrorCode::HostCallbackFailed,
                format!("host callback `{method}` failed without error details"),
            )
        });
        return Err(RpcError::Protocol {
            code: error_body.code,
            message: error_body.message,
            retryable: error_body.retryable,
            details: error_body.details,
        });
    }
    let result_value = response.result.ok_or_else(|| {
        RpcError::host_callback_failed(format!(
            "host callback `{method}` returned ok=true with missing `result`"
        ))
    })?;
    serde_json::from_value(result_value).map_err(|error| {
        RpcError::host_callback_failed(format!(
            "invalid host callback `{method}` result payload: {error}"
        ))
    })
}

fn validate_tool_definition(definition: &HostToolDefinition) -> Result<(), RpcError> {
    if definition.description.trim().is_empty() {
        return Err(RpcError::invalid_params(format!(
            "host tool `{}` description must not be empty",
            definition.name
        )));
    }
    if definition.description.len() > MAX_HOST_DESCRIPTION_BYTES {
        return Err(RpcError::invalid_params(format!(
            "host tool `{}` description exceeds {MAX_HOST_DESCRIPTION_BYTES} bytes",
            definition.name
        )));
    }
    if !definition.parameters.is_object() {
        return Err(RpcError::invalid_params(format!(
            "host tool `{}` `parameters` must be a JSON Schema object",
            definition.name
        )));
    }
    Ok(())
}
