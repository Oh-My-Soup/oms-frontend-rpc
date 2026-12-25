//! Fail-closed `R16` permission gate ([`RpcPermissionGate`] implementing
//! [`oms_sdk::TrustedApprovalChannel`]) and strictly isolated non-security UI [`DialogBroker`].
//!
//! # Security Invariant (`R16`)
//! - Capability approvals travel exclusively through [`RpcPermissionGate`] via
//!   `permission.request` / `permission.respond`.
//! - Ordinary host UI interactions travel exclusively through [`DialogBroker`] via
//!   `dialog.request` / `dialog.respond`.
//! - The two brokers own completely disjoint state maps and correlation namespaces: a
//!   `dialog.respond` frame can NEVER resolve, approve, or observe a pending `ApprovalRequest`.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, CapabilitySpec, ExecutionContextScope,
    SessionId,
};
use oms_sdk::{SdkError, TrustedApprovalChannel};
use tokio::sync::oneshot;

use crate::{
    error::{
        DEFAULT_APPROVAL_TIMEOUT, DEFAULT_DIALOG_TIMEOUT, MAX_PENDING_APPROVALS,
        MAX_PENDING_DIALOGS, RpcError,
    },
    ids::{RpcApprovalId, RpcDialogId},
    protocol::{
        DialogRequestEvent, PermissionRequestEvent, RpcDialogKind, RpcDialogResponse,
        RpcEventPayload, RpcPermissionOption, RpcPermissionOptionKind, RpcPermissionOutcome,
    },
};

/// Callback abstraction used by [`RpcPermissionGate`] and [`DialogBroker`] to push outbound
/// `permission.request` and `dialog.request` events onto the server's serialized writer.
#[async_trait]
pub trait RpcEventEmitter: Send + Sync {
    /// Emit a structured event frame onto the outbound RPC stream.
    async fn emit(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError>;
}

/// Fail-closed security policy governing [`RpcPermissionGate`] (`R16`).
#[derive(Debug, Clone)]
pub struct RpcPermissionPolicy {
    /// Maximum duration to wait for `permission.respond` before failing closed to `Denied`.
    pub timeout: Duration,
    /// When `true` (default), `ApprovalSeverity::Critical` requests fail closed immediately.
    pub block_critical_severity: bool,
    /// When `true` (default), high-risk destructive operations (`SecretUse`, networked
    /// `ProcessSpawn`, or `Delegate`) fail closed immediately before contacting the peer.
    pub block_high_risk_destructive: bool,
    /// Optional context scope attached when `allow_always` is selected on low/medium operations.
    pub scope_for_allow_always: Option<ExecutionContextScope>,
}

impl Default for RpcPermissionPolicy {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_APPROVAL_TIMEOUT,
            block_critical_severity: true,
            block_high_risk_destructive: true,
            scope_for_allow_always: None,
        }
    }
}

struct PendingApprovalEntry {
    sender: oneshot::Sender<RpcPermissionOutcome>,
}

#[derive(Default)]
struct PermissionGateState {
    closed_reason: Option<String>,
    pending: BTreeMap<RpcApprovalId, PendingApprovalEntry>,
}

/// Fail-closed `R16` permission gate implementing [`oms_sdk::TrustedApprovalChannel`].
///
/// Guarantees:
/// - High-risk destructive capabilities and critical severity fail closed (`hard_denial = true`)
///   without emitting a prompt on the wire.
/// - Missing response, timeout, peer EOF/disconnect, unknown `approval_id`, unknown `option_id`,
///   or `Cancelled` outcome ALL fail closed to [`ApprovalDecision::Denied`].
/// - Completely isolated from [`DialogBroker`]: `dialog.respond` can never touch this state.
pub struct RpcPermissionGate {
    emitter: Arc<dyn RpcEventEmitter>,
    policy: RpcPermissionPolicy,
    state: Mutex<PermissionGateState>,
}

impl RpcPermissionGate {
    /// Create a new [`RpcPermissionGate`] writing `permission.request` events through `emitter`.
    pub fn new(emitter: Arc<dyn RpcEventEmitter>, policy: RpcPermissionPolicy) -> Self {
        Self {
            emitter,
            policy,
            state: Mutex::new(PermissionGateState::default()),
        }
    }

    /// Resolve a pending approval using an inbound `permission.respond` frame (`R16`).
    ///
    /// Fails closed with [`crate::RpcErrorCode::ApprovalMismatch`] when `approval_id` does not
    /// match an active pending approval request.
    pub fn respond(
        &self,
        approval_id: &RpcApprovalId,
        outcome: RpcPermissionOutcome,
    ) -> Result<(), RpcError> {
        let entry = {
            let mut state = self.lock_state();
            state.pending.remove(approval_id)
        };
        let Some(pending) = entry else {
            return Err(RpcError::approval_mismatch(format!(
                "no pending permission request matching approval_id `{approval_id}`"
            )));
        };
        if pending.sender.send(outcome).is_err() {
            return Err(RpcError::approval_mismatch(format!(
                "permission request `{approval_id}` already settled"
            )));
        }
        Ok(())
    }

    /// Close the gate (e.g. on peer EOF/disconnect), causing all pending and future approvals to
    /// fail closed to [`ApprovalDecision::Denied`].
    pub fn close(&self, reason: impl Into<String>) {
        let reason_text = reason.into();
        let drained: Vec<PendingApprovalEntry> = {
            let mut state = self.lock_state();
            if state.closed_reason.is_none() {
                state.closed_reason = Some(reason_text.clone());
            }
            let keys: Vec<RpcApprovalId> = state.pending.keys().cloned().collect();
            let mut entries = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = state.pending.remove(&key) {
                    entries.push(entry);
                }
            }
            entries
        };
        for pending in drained {
            drop(pending.sender.send(RpcPermissionOutcome::Cancelled {
                reason: Some(reason_text.clone()),
            }));
        }
    }

    /// Return the current number of pending approval prompts.
    pub fn pending_count(&self) -> usize {
        self.lock_state().pending.len()
    }

    fn lock_state(&self) -> MutexGuard<'_, PermissionGateState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn high_risk_block_reason(&self, request: &ApprovalRequest) -> Option<&'static str> {
        if self.policy.block_critical_severity && request.severity == ApprovalSeverity::Critical {
            return Some("critical severity operations are blocked at the RPC permission gate");
        }
        if !self.policy.block_high_risk_destructive {
            return None;
        }
        for capability in &request.requested_capabilities {
            match capability {
                CapabilitySpec::SecretUse { .. } => {
                    return Some("secret_use capability cannot be approved over RPC");
                }
                CapabilitySpec::ProcessSpawn {
                    allow_network: true,
                    ..
                } => {
                    return Some("networked process_spawn is blocked as high-risk destructive");
                }
                CapabilitySpec::Delegate { .. } => {
                    return Some("delegation escalation cannot be approved over RPC");
                }
                CapabilitySpec::ProcessSpawn {
                    allow_network: false,
                    ..
                }
                | CapabilitySpec::FsRead { .. }
                | CapabilitySpec::FsWrite { .. }
                | CapabilitySpec::NetworkConnect { .. }
                | CapabilitySpec::SessionRead { .. }
                | CapabilitySpec::SessionAppend { .. }
                | CapabilitySpec::ArtifactRead { .. } => {}
            }
        }
        None
    }

    fn build_options(&self, severity: ApprovalSeverity) -> Vec<RpcPermissionOption> {
        let mut options = vec![RpcPermissionOption {
            option_id: "allow_once".to_owned(),
            label: "Allow once".to_owned(),
            kind: RpcPermissionOptionKind::AllowOnce,
        }];
        if matches!(severity, ApprovalSeverity::Low | ApprovalSeverity::Medium)
            && self.policy.scope_for_allow_always.is_some()
        {
            options.push(RpcPermissionOption {
                option_id: "allow_always".to_owned(),
                label: "Allow for scope".to_owned(),
                kind: RpcPermissionOptionKind::AllowAlways,
            });
        }
        options.push(RpcPermissionOption {
            option_id: "reject_once".to_owned(),
            label: "Reject".to_owned(),
            kind: RpcPermissionOptionKind::RejectOnce,
        });
        options.push(RpcPermissionOption {
            option_id: "reject_always".to_owned(),
            label: "Always reject".to_owned(),
            kind: RpcPermissionOptionKind::RejectAlways,
        });
        options
    }

    fn evaluate_outcome(
        &self,
        request: &ApprovalRequest,
        offered: &[RpcPermissionOption],
        outcome: RpcPermissionOutcome,
    ) -> ApprovalDecision {
        let now = now_unix_ms();
        match outcome {
            RpcPermissionOutcome::Cancelled { reason } => ApprovalDecision::Denied {
                reason: reason.unwrap_or_else(|| "RPC permission prompt cancelled".to_owned()),
                hard_denial: false,
                decided_at_unix_ms: now,
            },
            RpcPermissionOutcome::Selected { option_id } => {
                let Some(matched) = offered.iter().find(|opt| opt.option_id == option_id) else {
                    return ApprovalDecision::Denied {
                        reason: format!(
                            "unrecognized permission option_id `{option_id}` (fail-closed)"
                        ),
                        hard_denial: false,
                        decided_at_unix_ms: now,
                    };
                };
                match matched.kind {
                    RpcPermissionOptionKind::AllowOnce => ApprovalDecision::ApprovedOnce {
                        binding: request.binding.clone(),
                        decided_at_unix_ms: now,
                    },
                    RpcPermissionOptionKind::AllowAlways => {
                        if let Some(scope) = &self.policy.scope_for_allow_always {
                            ApprovalDecision::ApprovedForScope {
                                binding: request.binding.clone(),
                                scope: scope.clone(),
                                decided_at_unix_ms: now,
                            }
                        } else {
                            ApprovalDecision::ApprovedOnce {
                                binding: request.binding.clone(),
                                decided_at_unix_ms: now,
                            }
                        }
                    }
                    RpcPermissionOptionKind::RejectOnce => ApprovalDecision::Denied {
                        reason: "denied by RPC operator".to_owned(),
                        hard_denial: false,
                        decided_at_unix_ms: now,
                    },
                    RpcPermissionOptionKind::RejectAlways => ApprovalDecision::Denied {
                        reason: "hard-denied by RPC operator".to_owned(),
                        hard_denial: true,
                        decided_at_unix_ms: now,
                    },
                }
            }
        }
    }
}

#[async_trait]
impl TrustedApprovalChannel for RpcPermissionGate {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        let now = now_unix_ms();

        // 1. Block critical severity and high-risk destructive capabilities before touching wire.
        if let Some(reason) = self.high_risk_block_reason(&req) {
            return Ok(ApprovalDecision::Denied {
                reason: format!("{reason} (fail-closed)"),
                hard_denial: true,
                decided_at_unix_ms: now,
            });
        }

        // 2. Validate bounded approval_id fail-closed.
        let Ok(approval_id) = RpcApprovalId::new(req.approval_id.clone()) else {
            return Ok(ApprovalDecision::Denied {
                reason: "invalid approval_id format on ApprovalRequest (fail-closed)".to_owned(),
                hard_denial: false,
                decided_at_unix_ms: now,
            });
        };

        let offered = self.build_options(req.severity);
        let (tx, rx) = oneshot::channel::<RpcPermissionOutcome>();

        // 3. Register pending entry under strict bound (`CS-37`) and closed check.
        {
            let mut state = self.lock_state();
            if let Some(closed) = &state.closed_reason {
                return Ok(ApprovalDecision::Denied {
                    reason: format!("RPC permission gate closed: {closed} (fail-closed)"),
                    hard_denial: false,
                    decided_at_unix_ms: now,
                });
            }
            if state.pending.len() >= MAX_PENDING_APPROVALS {
                return Ok(ApprovalDecision::Denied {
                    reason: format!(
                        "maximum concurrent pending approvals ({MAX_PENDING_APPROVALS}) reached (fail-closed)"
                    ),
                    hard_denial: false,
                    decided_at_unix_ms: now,
                });
            }
            if state.pending.contains_key(&approval_id) {
                return Ok(ApprovalDecision::Denied {
                    reason: format!(
                        "duplicate pending approval_id `{approval_id}` rejected (fail-closed)"
                    ),
                    hard_denial: false,
                    decided_at_unix_ms: now,
                });
            }
            state
                .pending
                .insert(approval_id.clone(), PendingApprovalEntry { sender: tx });
        }

        // 4. Emit `permission.request` on the outbound wire.
        let wire_event = RpcEventPayload::PermissionRequest(PermissionRequestEvent {
            approval_id: approval_id.clone(),
            tool_id: req.binding.tool_id.clone(),
            summary: req.summary.clone(),
            severity: req.severity,
            options: offered.clone(),
        });
        if let Err(error) = self
            .emitter
            .emit(Some(req.binding.session_id), wire_event)
            .await
        {
            let _removed = self.lock_state().pending.remove(&approval_id);
            return Ok(ApprovalDecision::Denied {
                reason: format!("failed to emit permission.request (fail-closed): {error}"),
                hard_denial: false,
                decided_at_unix_ms: now_unix_ms(),
            });
        }

        // 5. Await operator `permission.respond` within bounded timeout; any failure fails closed.
        match tokio::time::timeout(self.policy.timeout, rx).await {
            Ok(Ok(outcome)) => Ok(self.evaluate_outcome(&req, &offered, outcome)),
            Ok(Err(_)) => Ok(ApprovalDecision::Denied {
                reason: "RPC permission request channel closed before response (fail-closed)"
                    .to_owned(),
                hard_denial: false,
                decided_at_unix_ms: now_unix_ms(),
            }),
            Err(_) => {
                let _removed = self.lock_state().pending.remove(&approval_id);
                Ok(ApprovalDecision::Denied {
                    reason: "RPC permission request timed out (fail-closed)".to_owned(),
                    hard_denial: false,
                    decided_at_unix_ms: now_unix_ms(),
                })
            }
        }
    }
}

/// Request specification submitted to [`DialogBroker::request_dialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogPrompt {
    /// Optional owning session identifier.
    pub session_id: Option<SessionId>,
    /// Dialog interaction kind (`select`, `confirm`, `input`, `editor`, `notify`).
    pub kind: RpcDialogKind,
    /// Prompt heading.
    pub title: String,
    /// Optional explanatory body.
    pub message: Option<String>,
    /// Option labels for `select` dialogs.
    pub options: Vec<String>,
    /// Input placeholder text.
    pub placeholder: Option<String>,
    /// Optional per-dialog timeout override (capped at `default_timeout` when `None`).
    pub timeout: Option<Duration>,
}

#[derive(Default)]
struct DialogBrokerState {
    closed_reason: Option<String>,
    pending: BTreeMap<RpcDialogId, oneshot::Sender<RpcDialogResponse>>,
}

/// Strictly non-security UI dialog broker (`dialog.request` / `dialog.respond`), completely
/// disjoint from [`RpcPermissionGate`] (`R16`).
pub struct DialogBroker {
    emitter: Arc<dyn RpcEventEmitter>,
    default_timeout: Duration,
    next_id: AtomicU64,
    state: Mutex<DialogBrokerState>,
}

impl DialogBroker {
    /// Create a new [`DialogBroker`] using [`DEFAULT_DIALOG_TIMEOUT`].
    pub fn new(emitter: Arc<dyn RpcEventEmitter>) -> Self {
        Self::with_timeout(emitter, DEFAULT_DIALOG_TIMEOUT)
    }

    /// Create a new [`DialogBroker`] with an explicit default timeout.
    pub fn with_timeout(emitter: Arc<dyn RpcEventEmitter>, default_timeout: Duration) -> Self {
        Self {
            emitter,
            default_timeout,
            next_id: AtomicU64::new(1),
            state: Mutex::new(DialogBrokerState::default()),
        }
    }

    /// Emit a non-security `dialog.request` event and await its correlated `dialog.respond`.
    pub async fn request_dialog(
        &self,
        prompt: DialogPrompt,
    ) -> Result<RpcDialogResponse, RpcError> {
        let dialog_id = self.allocate_dialog_id()?;
        let timeout = prompt.timeout.unwrap_or(self.default_timeout);
        let timeout_ms = u64::try_from(timeout.as_millis()).ok();
        let (tx, rx) = oneshot::channel::<RpcDialogResponse>();

        {
            let mut state = self.lock_state();
            if let Some(closed) = &state.closed_reason {
                return Err(RpcError::cancelled(format!(
                    "dialog broker closed: {closed}"
                )));
            }
            if state.pending.len() >= MAX_PENDING_DIALOGS {
                return Err(RpcError::limit_exceeded(format!(
                    "maximum concurrent pending dialogs ({MAX_PENDING_DIALOGS}) reached"
                )));
            }
            state.pending.insert(dialog_id.clone(), tx);
        }

        let event = RpcEventPayload::DialogRequest(DialogRequestEvent {
            dialog_id: dialog_id.clone(),
            kind: prompt.kind,
            title: prompt.title,
            message: prompt.message,
            options: prompt.options,
            placeholder: prompt.placeholder,
            timeout_ms,
        });
        if let Err(error) = self.emitter.emit(prompt.session_id, event).await {
            let _removed = self.lock_state().pending.remove(&dialog_id);
            return Err(error);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(RpcError::cancelled(
                "dialog closed before receiving response",
            )),
            Err(_) => {
                let _removed = self.lock_state().pending.remove(&dialog_id);
                Err(RpcError::timeout(format!("dialog `{dialog_id}` timed out")))
            }
        }
    }

    /// Deliver an inbound `dialog.respond` reply to a pending dialog waiter.
    pub fn respond(
        &self,
        dialog_id: &RpcDialogId,
        response: RpcDialogResponse,
    ) -> Result<(), RpcError> {
        let sender = {
            let mut state = self.lock_state();
            state.pending.remove(dialog_id)
        };
        let Some(tx) = sender else {
            return Err(RpcError::not_found(format!(
                "no pending dialog matching dialog_id `{dialog_id}`"
            )));
        };
        if tx.send(response).is_err() {
            return Err(RpcError::not_found(format!(
                "dialog `{dialog_id}` already settled"
            )));
        }
        Ok(())
    }

    /// Close all pending dialogs on disconnect or server shutdown.
    pub fn close(&self, reason: impl Into<String>) {
        let reason_text = reason.into();
        let senders: Vec<oneshot::Sender<RpcDialogResponse>> = {
            let mut state = self.lock_state();
            if state.closed_reason.is_none() {
                state.closed_reason = Some(reason_text.clone());
            }
            let keys: Vec<RpcDialogId> = state.pending.keys().cloned().collect();
            let mut drained = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(sender) = state.pending.remove(&key) {
                    drained.push(sender);
                }
            }
            drained
        };
        for tx in senders {
            drop(tx.send(RpcDialogResponse::Dismissed {
                reason: Some(reason_text.clone()),
            }));
        }
    }

    /// Return the current number of pending dialogs.
    pub fn pending_count(&self) -> usize {
        self.lock_state().pending.len()
    }

    fn allocate_dialog_id(&self) -> Result<RpcDialogId, RpcError> {
        let seq = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(1)
            });
        match seq {
            Ok(id_num) => RpcDialogId::new(format!("dlg-{id_num}")),
            Err(_) => Err(RpcError::limit_exceeded("dialog ID counter overflowed")),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, DialogBrokerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
