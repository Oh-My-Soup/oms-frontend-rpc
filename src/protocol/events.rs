//! Structured outbound RPC events (`turn.start`, `text.delta`, `thinking.delta`, `tool.start`,
//! `tool.progress`, `tool.end`, `subagent.event`, `permission.request`, `dialog.request`,
//! `turn.end`, `error`) and canonical [`oms_contracts::EngineEvent`] mapping.

use oms_contracts::{
    ApprovalSeverity, BranchId, EffectLifecycleState, EngineEvent, HostUiRequest, LeaseEpoch,
    LogicalCallId, ProviderFinishReason, RunId, SessionId, ToolOutcome, TurnId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::RpcErrorCode,
    ids::{RpcApprovalId, RpcDialogId, RpcRequestId, SubagentId},
    protocol::runtime::RpcPermissionOption,
};

/// Event names that cannot be suppressed by `rpc.event_filter` (security and liveness critical).
pub const UNFILTERABLE_EVENT_NAMES: &[&str] = &["permission.request", "dialog.request", "error"];

/// Subagent event sub-category carried on `subagent.event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentEventKind {
    /// Subagent started execution.
    Started,
    /// Incremental progress update from subagent.
    Progress,
    /// Subagent finished normally.
    Completed,
    /// Subagent failed with an error.
    Failed,
    /// Subagent was cancelled.
    Cancelled,
}

/// Kind of non-security host UI dialog emitted on `dialog.request` (`R16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcDialogKind {
    /// Choose one item from a fixed option list.
    Select,
    /// Boolean yes/no confirmation (non-security UX only).
    Confirm,
    /// Single-line text prompt.
    Input,
    /// Multi-line editor prompt.
    Editor,
    /// Informational notification.
    Notify,
}

/// Payload for `session.ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReadyEvent {
    /// Session identifier.
    pub session_id: SessionId,
    /// Active branch identifier.
    pub branch_id: BranchId,
    /// Current lease epoch.
    pub lease_epoch: LeaseEpoch,
}

/// Payload for `turn.start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnStartEvent {
    /// Active run identifier.
    pub run_id: RunId,
    /// Active turn identifier.
    pub turn_id: TurnId,
}

/// Payload for `text.delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDeltaEvent {
    /// Active turn identifier.
    pub turn_id: TurnId,
    /// Incremental redacted assistant text chunk.
    pub delta: String,
}

/// Payload for `thinking.delta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingDeltaEvent {
    /// Active run identifier.
    pub run_id: RunId,
    /// Active turn identifier.
    pub turn_id: TurnId,
    /// Incremental redacted reasoning text chunk.
    pub delta: String,
}

/// Payload for `tool.start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStartEvent {
    /// Active turn identifier.
    pub turn_id: TurnId,
    /// OMS logical call identifier.
    pub logical_call_id: LogicalCallId,
    /// Tool name being invoked.
    pub tool_name: String,
    /// Current durable effect lifecycle state.
    pub state: EffectLifecycleState,
}

/// Payload for `tool.progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProgressEvent {
    /// Optional active turn identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    /// OMS logical call identifier.
    pub logical_call_id: LogicalCallId,
    /// Redacted progress status message.
    pub message: String,
    /// Optional byte progress count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_processed: Option<u64>,
    /// Optional expected total byte count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
}

/// Payload for `tool.end`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolEndEvent {
    /// Active turn identifier.
    pub turn_id: TurnId,
    /// OMS logical call identifier.
    pub logical_call_id: LogicalCallId,
    /// Tool name that finished.
    pub tool_name: String,
    /// Terminal structured tool outcome (`oms_contracts::ToolOutcome`).
    pub outcome: ToolOutcome,
}

/// Payload for `subagent.event`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubagentEvent {
    /// Subagent identifier.
    pub subagent_id: SubagentId,
    /// Lifecycle/progress event category.
    pub kind: SubagentEventKind,
    /// Redacted concise event summary.
    pub summary: String,
    /// Optional structured auxiliary payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

/// Payload for `permission.request` (isolated `R16` approval surface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequestEvent {
    /// Exact correlation identifier that `permission.respond` MUST echo.
    pub approval_id: RpcApprovalId,
    /// Tool identifier requesting capability approval.
    pub tool_id: String,
    /// Redacted human-readable action summary.
    pub summary: String,
    /// User-facing UX severity hint (NOT security authority).
    pub severity: ApprovalSeverity,
    /// Offered permission choices validated fail-closed on reply.
    pub options: Vec<RpcPermissionOption>,
}

/// Payload for `dialog.request` (strictly non-security UI surface, `R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogRequestEvent {
    /// Correlation identifier echoed by `dialog.respond`.
    pub dialog_id: RpcDialogId,
    /// Dialog interaction kind.
    pub kind: RpcDialogKind,
    /// Prompt title.
    pub title: String,
    /// Optional descriptive body message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Option labels for `select` dialogs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    /// Placeholder text for `input` or `editor` dialogs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Optional timeout hint in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Payload for `turn.end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnEndEvent {
    /// Completed run identifier.
    pub run_id: RunId,
    /// Completed turn identifier.
    pub turn_id: TurnId,
    /// Provider finish reason.
    pub finish_reason: ProviderFinishReason,
}

/// Payload for `error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEvent {
    /// Machine-readable error category.
    pub code: RpcErrorCode,
    /// Redacted human-readable error message.
    pub message: String,
    /// Optional associated run identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    /// Optional associated turn identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
}

/// Payload for `host_tool.cancel` and `uri.cancel` cancellation notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCancelEvent {
    /// Correlation ID of the in-flight reverse RPC request being cancelled.
    pub target_request_id: RpcRequestId,
}

/// Tagged union of all structured events emitted by [`crate::RpcServer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum RpcEventPayload {
    /// Session initialized or resumed with active lease epoch.
    #[serde(rename = "session.ready")]
    SessionReady(SessionReadyEvent),
    /// Agent turn started.
    #[serde(rename = "turn.start")]
    TurnStart(TurnStartEvent),
    /// Incremental assistant text chunk.
    #[serde(rename = "text.delta")]
    TextDelta(TextDeltaEvent),
    /// Incremental assistant reasoning/thinking chunk.
    #[serde(rename = "thinking.delta")]
    ThinkingDelta(ThinkingDeltaEvent),
    /// Tool execution lifecycle state started/updated.
    #[serde(rename = "tool.start")]
    ToolStart(ToolStartEvent),
    /// Incremental tool execution progress update.
    #[serde(rename = "tool.progress")]
    ToolProgress(ToolProgressEvent),
    /// Terminal tool execution result.
    #[serde(rename = "tool.end")]
    ToolEnd(ToolEndEvent),
    /// Subagent lifecycle or progress event.
    #[serde(rename = "subagent.event")]
    SubagentEvent(SubagentEvent),
    /// Trusted `R16` capability approval request (NEVER merged with `dialog.request`).
    #[serde(rename = "permission.request")]
    PermissionRequest(PermissionRequestEvent),
    /// Non-security host UI dialog request.
    #[serde(rename = "dialog.request")]
    DialogRequest(DialogRequestEvent),
    /// Agent turn finished cleanly.
    #[serde(rename = "turn.end")]
    TurnEnd(TurnEndEvent),
    /// Structured error or turn failure event.
    #[serde(rename = "error")]
    Error(ErrorEvent),
    /// Server aborted an in-flight `host_tool.invoke` reverse RPC.
    #[serde(rename = "host_tool.cancel")]
    HostToolCancel(HostCancelEvent),
    /// Server aborted an in-flight `uri.read` or `uri.write` reverse RPC.
    #[serde(rename = "uri.cancel")]
    UriCancel(HostCancelEvent),
}

impl RpcEventPayload {
    /// Canonical wire event name used for serialization and `rpc.event_filter`.
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::SessionReady(_) => "session.ready",
            Self::TurnStart(_) => "turn.start",
            Self::TextDelta(_) => "text.delta",
            Self::ThinkingDelta(_) => "thinking.delta",
            Self::ToolStart(_) => "tool.start",
            Self::ToolProgress(_) => "tool.progress",
            Self::ToolEnd(_) => "tool.end",
            Self::SubagentEvent(_) => "subagent.event",
            Self::PermissionRequest(_) => "permission.request",
            Self::DialogRequest(_) => "dialog.request",
            Self::TurnEnd(_) => "turn.end",
            Self::Error(_) => "error",
            Self::HostToolCancel(_) => "host_tool.cancel",
            Self::UriCancel(_) => "uri.cancel",
        }
    }

    /// Returns `true` when this event is security- or liveness-critical and may never be filtered.
    pub const fn is_unfilterable(&self) -> bool {
        matches!(
            self,
            Self::PermissionRequest(_)
                | Self::DialogRequest(_)
                | Self::Error(_)
                | Self::HostToolCancel(_)
                | Self::UriCancel(_)
        )
    }
}

/// Map a canonical [`oms_contracts::EngineEvent`] into `(Option<SessionId>, RpcEventPayload)`.
///
/// Preserves `R16`: `EngineEvent::HostUiRequested` maps strictly to `dialog.request` and NEVER
/// emits a `permission.request` event.
pub fn map_engine_event_to_rpc(event: &EngineEvent) -> (Option<SessionId>, RpcEventPayload) {
    match event {
        EngineEvent::SessionReady {
            session_id,
            branch_id,
            lease_epoch,
        } => (
            Some(*session_id),
            RpcEventPayload::SessionReady(SessionReadyEvent {
                session_id: *session_id,
                branch_id: *branch_id,
                lease_epoch: *lease_epoch,
            }),
        ),
        EngineEvent::TurnStarted {
            session_id,
            run_id,
            turn_id,
        } => (
            Some(*session_id),
            RpcEventPayload::TurnStart(TurnStartEvent {
                run_id: *run_id,
                turn_id: *turn_id,
            }),
        ),
        EngineEvent::AssistantTextDelta {
            session_id,
            turn_id,
            delta,
        } => (
            Some(*session_id),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id: *turn_id,
                delta: delta.clone(),
            }),
        ),
        EngineEvent::AssistantReasoningDelta {
            session_id,
            run_id,
            turn_id,
            delta,
        } => (
            Some(*session_id),
            RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                run_id: *run_id,
                turn_id: *turn_id,
                delta: delta.clone(),
            }),
        ),
        EngineEvent::ToolCallStatus {
            session_id,
            turn_id,
            logical_call_id,
            tool_name,
            state,
        } => (
            Some(*session_id),
            RpcEventPayload::ToolStart(ToolStartEvent {
                turn_id: *turn_id,
                logical_call_id: *logical_call_id,
                tool_name: tool_name.clone(),
                state: *state,
            }),
        ),
        EngineEvent::ToolProgress(progress) => (
            None,
            RpcEventPayload::ToolProgress(ToolProgressEvent {
                turn_id: None,
                logical_call_id: progress.logical_call_id,
                message: progress.message.clone(),
                bytes_processed: progress.bytes_processed,
                total_bytes: progress.total_bytes,
            }),
        ),
        EngineEvent::ToolCallFinished {
            session_id,
            turn_id,
            result,
        } => (
            Some(*session_id),
            RpcEventPayload::ToolEnd(ToolEndEvent {
                turn_id: *turn_id,
                logical_call_id: result.logical_call_id,
                tool_name: result.tool_name.clone(),
                outcome: result.outcome.clone(),
            }),
        ),
        EngineEvent::TurnCompleted {
            session_id,
            run_id,
            turn_id,
            finish_reason,
        } => (
            Some(*session_id),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id: *run_id,
                turn_id: *turn_id,
                finish_reason: *finish_reason,
            }),
        ),
        EngineEvent::TurnFailed {
            session_id,
            run_id,
            turn_id,
            code,
            message,
        } => (
            Some(*session_id),
            RpcEventPayload::Error(ErrorEvent {
                code: RpcErrorCode::InternalError,
                message: format!("{code}: {message}"),
                run_id: Some(*run_id),
                turn_id: Some(*turn_id),
            }),
        ),
        EngineEvent::HostUiRequested(ui_request) => (None, map_host_ui_request(ui_request)),
        EngineEvent::Warning { code, message } | EngineEvent::Error { code, message } => (
            None,
            RpcEventPayload::Error(ErrorEvent {
                code: RpcErrorCode::InternalError,
                message: format!("{code}: {message}"),
                run_id: None,
                turn_id: None,
            }),
        ),
    }
}

fn map_host_ui_request(request: &HostUiRequest) -> RpcEventPayload {
    match request {
        HostUiRequest::SelectOption {
            request_id,
            prompt,
            options,
        } => RpcEventPayload::DialogRequest(DialogRequestEvent {
            dialog_id: fallback_dialog_id(request_id),
            kind: RpcDialogKind::Select,
            title: prompt.clone(),
            message: None,
            options: options.clone(),
            placeholder: None,
            timeout_ms: None,
        }),
        HostUiRequest::PromptInput {
            request_id,
            prompt,
            placeholder,
        } => RpcEventPayload::DialogRequest(DialogRequestEvent {
            dialog_id: fallback_dialog_id(request_id),
            kind: RpcDialogKind::Input,
            title: prompt.clone(),
            message: None,
            options: Vec::new(),
            placeholder: placeholder.clone(),
            timeout_ms: None,
        }),
        HostUiRequest::Notify {
            request_id,
            title,
            body,
        } => RpcEventPayload::DialogRequest(DialogRequestEvent {
            dialog_id: fallback_dialog_id(request_id),
            kind: RpcDialogKind::Notify,
            title: title.clone(),
            message: Some(body.clone()),
            options: Vec::new(),
            placeholder: None,
            timeout_ms: None,
        }),
    }
}

fn fallback_dialog_id(raw: &str) -> RpcDialogId {
    if let Ok(parsed) = RpcDialogId::new(raw) {
        return parsed;
    }
    let sanitized: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(64)
        .collect();
    RpcDialogId::new(sanitized).unwrap_or_else(|_| RpcDialogId::fallback())
}
