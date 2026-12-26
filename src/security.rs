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
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, CapabilitySpec, ExecutionContextScope,
    SessionId, SpeculationClass,
};
use oms_sdk::{Clock, SdkError, SystemClock, TrustedApprovalChannel};
use tokio::sync::oneshot;

use crate::{
    error::{DEFAULT_DIALOG_TIMEOUT, MAX_PENDING_APPROVALS, MAX_PENDING_DIALOGS, RpcError},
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
    /// Longest wait for `permission.respond` before failing closed to `Denied`. `None` (default)
    /// waits until the client answers, aborts the turn, or disconnects.
    pub timeout: Option<Duration>,
    /// When `true` (default), `ApprovalSeverity::Critical` requests fail closed immediately.
    pub block_critical_severity: bool,
    /// When `true` (default), high-risk destructive operations (`SecretUse`, networked
    /// `ProcessSpawn`, or `Delegate`) fail closed immediately before contacting the peer.
    pub block_high_risk_destructive: bool,
    /// Optional context scope attached when `allow_always` is selected on eligible operations
    /// (low/medium severity, non-`Effectful` speculation, and non-`ProcessSpawn`/`SecretUse`/`Delegate`
    /// capabilities per `R6`/`R13`/`R16`).
    pub scope_for_allow_always: Option<ExecutionContextScope>,
}

impl Default for RpcPermissionPolicy {
    fn default() -> Self {
        Self {
            timeout: None,
            block_critical_severity: true,
            block_high_risk_destructive: true,
            scope_for_allow_always: None,
        }
    }
}

struct PendingApprovalEntry {
    token: u64,
    sender: oneshot::Sender<RpcPermissionOutcome>,
}

#[derive(Default)]
struct PermissionGateState {
    closed_reason: Option<String>,
    next_token: u64,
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
    clock: Arc<dyn Clock>,
    state: Mutex<PermissionGateState>,
}

impl RpcPermissionGate {
    /// Create a new [`RpcPermissionGate`] writing `permission.request` events through `emitter`.
    pub fn new(emitter: Arc<dyn RpcEventEmitter>, policy: RpcPermissionPolicy) -> Self {
        Self::with_clock(emitter, policy, Arc::new(SystemClock))
    }

    /// Create a new [`RpcPermissionGate`] with an explicit [`oms_sdk::Clock`] (for deterministic
    /// timestamps in tests).
    pub fn with_clock(
        emitter: Arc<dyn RpcEventEmitter>,
        policy: RpcPermissionPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            emitter,
            policy,
            clock,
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

    fn build_options(&self, request: &ApprovalRequest) -> Vec<RpcPermissionOption> {
        let mut options = vec![RpcPermissionOption {
            option_id: "allow_once".to_owned(),
            label: "Allow once".to_owned(),
            kind: RpcPermissionOptionKind::AllowOnce,
        }];
        if is_request_allow_always_eligible(request) && self.policy.scope_for_allow_always.is_some()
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
        let now = self.clock.now_unix_ms();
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
                        if !is_request_allow_always_eligible(request) {
                            return ApprovalDecision::Denied {
                                reason: "allow_always is not permitted for requested capabilities or speculation class (fail-closed)"
                                    .to_owned(),
                                hard_denial: false,
                                decided_at_unix_ms: now,
                            };
                        }
                        if let Some(scope) = &self.policy.scope_for_allow_always {
                            ApprovalDecision::ApprovedForScope {
                                binding: request.binding.clone(),
                                scope: scope.clone(),
                                decided_at_unix_ms: now,
                            }
                        } else {
                            ApprovalDecision::Denied {
                                reason: "allow_always selected without configured execution context scope (fail-closed)"
                                    .to_owned(),
                                hard_denial: false,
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

/// Returns `true` iff `request` is eligible to offer or grant `allow_always` (`ApprovedForScope`)
/// under RFC-0001 §4.3 (`R6`, `R13`, `R16`).
///
/// `ApprovalSeverity::High`/`Critical`, `SpeculationClass::Effectful`, empty capability lists,
/// and `ProcessSpawn` / `SecretUse` / `Delegate` capabilities are NEVER eligible.
fn is_request_allow_always_eligible(request: &ApprovalRequest) -> bool {
    if request.severity >= ApprovalSeverity::High {
        return false;
    }
    if request.speculation_class == SpeculationClass::Effectful {
        return false;
    }
    if request.requested_capabilities.is_empty() {
        return false;
    }
    request.requested_capabilities.iter().all(|cap| match cap {
        CapabilitySpec::FsRead { .. }
        | CapabilitySpec::FsWrite { .. }
        | CapabilitySpec::NetworkConnect { .. }
        | CapabilitySpec::SessionRead { .. }
        | CapabilitySpec::SessionAppend { .. }
        | CapabilitySpec::ArtifactRead { .. } => true,
        CapabilitySpec::ProcessSpawn { .. }
        | CapabilitySpec::SecretUse { .. }
        | CapabilitySpec::Delegate { .. } => false,
    })
}

struct PendingApprovalGuard<'a> {
    gate: &'a RpcPermissionGate,
    approval_id: RpcApprovalId,
    token: u64,
}

impl Drop for PendingApprovalGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.lock_state();
        if state
            .pending
            .get(&self.approval_id)
            .is_some_and(|entry| entry.token == self.token)
        {
            let _removed = state.pending.remove(&self.approval_id);
        }
    }
}

#[async_trait]
impl TrustedApprovalChannel for RpcPermissionGate {
    async fn request_approval(&self, req: ApprovalRequest) -> Result<ApprovalDecision, SdkError> {
        let now = self.clock.now_unix_ms();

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

        let offered = self.build_options(&req);
        let (tx, rx) = oneshot::channel::<RpcPermissionOutcome>();

        // 3. Register pending entry under strict bound (`CS-37`) and closed check.
        let entry_token = {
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
            let Some(next_token) = state.next_token.checked_add(1) else {
                return Ok(ApprovalDecision::Denied {
                    reason: "approval correlation token overflowed (fail-closed)".to_owned(),
                    hard_denial: false,
                    decided_at_unix_ms: now,
                });
            };
            let token = state.next_token;
            state.next_token = next_token;
            state.pending.insert(
                approval_id.clone(),
                PendingApprovalEntry { token, sender: tx },
            );
            token
        };
        let _pending_guard = PendingApprovalGuard {
            gate: self,
            approval_id: approval_id.clone(),
            token: entry_token,
        };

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
            return Ok(ApprovalDecision::Denied {
                reason: format!("failed to emit permission.request (fail-closed): {error}"),
                hard_denial: false,
                decided_at_unix_ms: self.clock.now_unix_ms(),
            });
        }

        // 5. Await operator `permission.respond`; any failure fails closed.
        let answer = match self.policy.timeout {
            Some(limit) => tokio::time::timeout(limit, rx).await.ok(),
            None => Some(rx.await),
        };
        match answer {
            Some(Ok(outcome)) => Ok(self.evaluate_outcome(&req, &offered, outcome)),
            Some(Err(_)) => Ok(ApprovalDecision::Denied {
                reason: "RPC permission request channel closed before response (fail-closed)"
                    .to_owned(),
                hard_denial: false,
                decided_at_unix_ms: self.clock.now_unix_ms(),
            }),
            None => Ok(ApprovalDecision::Denied {
                reason: "RPC permission request timed out (fail-closed)".to_owned(),
                hard_denial: false,
                decided_at_unix_ms: self.clock.now_unix_ms(),
            }),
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
        let mut pending_guard = PendingDialogGuard {
            broker: self,
            dialog_id: dialog_id.clone(),
            active: true,
        };

        let event = RpcEventPayload::DialogRequest(DialogRequestEvent {
            dialog_id: dialog_id.clone(),
            kind: prompt.kind,
            title: prompt.title,
            message: prompt.message,
            options: prompt.options,
            placeholder: prompt.placeholder,
            timeout_ms,
        });
        self.emitter.emit(prompt.session_id, event).await?;

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(response)) => {
                pending_guard.active = false;
                Ok(response)
            }
            Ok(Err(_)) => {
                pending_guard.active = false;
                Err(RpcError::cancelled(
                    "dialog closed before receiving response",
                ))
            }
            Err(_) => Err(RpcError::timeout(format!("dialog `{dialog_id}` timed out"))),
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

struct PendingDialogGuard<'a> {
    broker: &'a DialogBroker,
    dialog_id: RpcDialogId,
    active: bool,
}

impl Drop for PendingDialogGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _removed = self.broker.lock_state().pending.remove(&self.dialog_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::{
        ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, ContentDigest,
        FsConstraints, LeaseEpoch, LogicalCallId, PolicyEpoch, ResourceHandleId, SecretHandleId,
    };
    use oms_sdk::FixedClock;

    use super::*;

    struct NoopEmitter;

    #[async_trait]
    impl RpcEventEmitter for NoopEmitter {
        async fn emit(
            &self,
            _session_id: Option<SessionId>,
            _payload: RpcEventPayload,
        ) -> Result<(), RpcError> {
            Ok(())
        }
    }

    fn make_request(
        severity: ApprovalSeverity,
        capabilities: Vec<CapabilitySpec>,
        speculation_class: SpeculationClass,
    ) -> ApprovalRequest {
        ApprovalRequest {
            approval_id: "appr-unit".to_owned(),
            severity,
            summary: "unit test approval".to_owned(),
            requested_capabilities: capabilities,
            binding: AuthorizationBinding {
                module_digest: ArtifactDigest::sha256_of(b"mod"),
                tool_id: "tool".to_owned(),
                finalized_op_digest: ContentDigest::sha256_of(b"op"),
                resolved_resource_ids: vec![ResourceHandleId::new("ws").unwrap()],
                logical_call_id: LogicalCallId::initial(),
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                lease_epoch: LeaseEpoch::initial(),
                policy_epoch: PolicyEpoch::initial(),
                capability_epoch: CapabilityEpoch::initial(),
            },
            speculation_class,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn default_gate_accepts_an_answer_after_ten_minutes() {
        let gate = RpcPermissionGate::new(Arc::new(NoopEmitter), RpcPermissionPolicy::default());
        let request = make_request(ApprovalSeverity::Medium, Vec::new(), SpeculationClass::None);
        let approval_id = RpcApprovalId::new(request.approval_id.clone()).unwrap();

        let (decision, ()) = tokio::join!(gate.request_approval(request), async {
            tokio::time::sleep(Duration::from_secs(600)).await;
            gate.respond(
                &approval_id,
                RpcPermissionOutcome::Selected {
                    option_id: "allow_once".to_owned(),
                },
            )
            .unwrap();
        });

        assert!(matches!(
            decision.unwrap(),
            ApprovalDecision::ApprovedOnce { .. }
        ));
    }

    #[test]
    fn allow_always_without_scope_or_on_ineligible_request_fails_closed_to_denied() {
        let clock = Arc::new(FixedClock::new(1_700_000_000_123));
        let gate_no_scope = RpcPermissionGate::with_clock(
            Arc::new(NoopEmitter),
            RpcPermissionPolicy {
                scope_for_allow_always: None,
                ..RpcPermissionPolicy::default()
            },
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let low_fs_read = make_request(
            ApprovalSeverity::Low,
            vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("ws").unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
            SpeculationClass::None,
        );
        let forged_options = vec![RpcPermissionOption {
            option_id: "allow_always".to_owned(),
            label: "Allow for scope".to_owned(),
            kind: RpcPermissionOptionKind::AllowAlways,
        }];
        let decision = gate_no_scope.evaluate_outcome(
            &low_fs_read,
            &forged_options,
            RpcPermissionOutcome::Selected {
                option_id: "allow_always".to_owned(),
            },
        );
        assert!(matches!(
            decision,
            ApprovalDecision::Denied {
                hard_denial: false,
                decided_at_unix_ms: 1_700_000_000_123,
                ..
            }
        ));

        let gate_with_scope = RpcPermissionGate::with_clock(
            Arc::new(NoopEmitter),
            RpcPermissionPolicy {
                block_high_risk_destructive: false,
                scope_for_allow_always: Some(ExecutionContextScope::UserGlobal),
                ..RpcPermissionPolicy::default()
            },
            clock,
        );
        let ineligible_cases = [
            make_request(
                ApprovalSeverity::Low,
                vec![CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
                    allow_network: false,
                }],
                SpeculationClass::None,
            ),
            make_request(
                ApprovalSeverity::Low,
                vec![CapabilitySpec::FsRead {
                    root_handle: ResourceHandleId::new("ws").unwrap(),
                    subpath: None,
                    constraints: FsConstraints::default(),
                }],
                SpeculationClass::Effectful,
            ),
            make_request(
                ApprovalSeverity::Low,
                vec![CapabilitySpec::SecretUse {
                    secret_handle: SecretHandleId::new("sec-1").unwrap(),
                    destination_origin: "https://example.invalid".to_owned(),
                    operation: "get".to_owned(),
                }],
                SpeculationClass::None,
            ),
            make_request(
                ApprovalSeverity::Low,
                vec![CapabilitySpec::Delegate {
                    delegatable: Vec::new(),
                    max_depth: 1,
                }],
                SpeculationClass::None,
            ),
        ];
        for req in ineligible_cases {
            let offered = gate_with_scope.build_options(&req);
            assert!(
                !offered
                    .iter()
                    .any(|opt| opt.kind == RpcPermissionOptionKind::AllowAlways),
                "allow_always must not be offered for {req:?}"
            );
            let evaluated = gate_with_scope.evaluate_outcome(
                &req,
                &forged_options,
                RpcPermissionOutcome::Selected {
                    option_id: "allow_always".to_owned(),
                },
            );
            assert!(
                matches!(
                    evaluated,
                    ApprovalDecision::Denied {
                        decided_at_unix_ms: 1_700_000_000_123,
                        ..
                    }
                ),
                "allow_always must fail closed for {req:?}, got {evaluated:?}"
            );
        }
    }
}
