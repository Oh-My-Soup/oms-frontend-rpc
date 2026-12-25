//! Subagent, background job, non-security dialog, `R16` permission response, and brokered
//! OAuth/authentication DTOs.

use oms_contracts::{SecretHandleId, SessionId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{JobId, ProviderId, RpcApprovalId, RpcDialogId, SubagentId};

/// Lifecycle state of a tracked subagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcSubagentStatus {
    /// Queued to start.
    Pending,
    /// Actively executing turns.
    Running,
    /// Finished normally.
    Completed,
    /// Terminated by error.
    Failed,
    /// Cancelled before completion.
    Cancelled,
}

/// Snapshot of a subagent returned by `subagent.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcSubagentInfo {
    /// Stable bounded subagent identifier.
    pub subagent_id: SubagentId,
    /// Owning parent session identifier.
    pub parent_session_id: SessionId,
    /// Role or agent profile label.
    pub role: String,
    /// Current lifecycle state.
    pub status: RpcSubagentStatus,
    /// Optional concise task summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Parameters for `subagent.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentListParams {
    /// Optional parent session filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `subagent.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentListResult {
    /// Tracked subagents.
    pub subagents: Vec<RpcSubagentInfo>,
    /// Currently focused subagent identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused: Option<SubagentId>,
}

/// Parameters for `subagent.focus`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentFocusParams {
    /// Subagent to focus (`None` clears focus back to the root session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_id: Option<SubagentId>,
}

/// Result for `subagent.focus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentFocusResult {
    /// Newly focused subagent identifier (`None` when root session is focused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focused: Option<SubagentId>,
}

/// Parameters for `subagent.cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentCancelParams {
    /// Target subagent to cancel.
    pub subagent_id: SubagentId,
    /// Optional cancellation reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result for `subagent.cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentCancelResult {
    /// Target subagent identifier.
    pub subagent_id: SubagentId,
    /// Whether the subagent was running and cancelled.
    pub cancelled: bool,
}

/// Lifecycle state of an asynchronous background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcJobStatus {
    /// Queued for execution.
    Queued,
    /// Currently executing.
    Running,
    /// Finished cleanly.
    Completed,
    /// Failed with error.
    Failed,
    /// Explicitly cancelled.
    Cancelled,
}

/// Metadata row returned by `jobs.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcJobInfo {
    /// Stable bounded job identifier.
    pub job_id: JobId,
    /// Short job kind or command label (e.g. `"bash"`, `"eval"`, `"compaction"`).
    pub kind: String,
    /// Current status.
    pub status: RpcJobStatus,
    /// Optional redacted summary of current progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Start timestamp in Unix epoch milliseconds.
    pub started_at_unix_ms: u64,
}

/// Parameters for `jobs.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsListParams {
    /// When `true`, include completed/failed/cancelled jobs alongside active ones.
    #[serde(default)]
    pub include_finished: bool,
}

/// Result for `jobs.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsListResult {
    /// Matching background jobs.
    pub jobs: Vec<RpcJobInfo>,
}

/// Parameters for `jobs.cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsCancelParams {
    /// Target job identifier.
    pub job_id: JobId,
    /// Optional cancellation reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result for `jobs.cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobsCancelResult {
    /// Target job identifier.
    pub job_id: JobId,
    /// Whether the job was active and cancelled.
    pub cancelled: bool,
}

/// Non-security host UI dialog reply payload (`dialog.respond`).
///
/// Per RFC-0001 `R16`, dialog responses can NEVER resolve a capability approval request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RpcDialogResponse {
    /// Selected option value or index for a `select` dialog.
    Selected {
        /// Selected option index.
        index: usize,
        /// Optional selected option label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    /// Boolean confirmation for a `confirm` dialog.
    Confirmed {
        /// User confirmation result.
        confirmed: bool,
    },
    /// Free-text input for an `input` or `editor` dialog.
    Text {
        /// Submitted text content.
        value: String,
    },
    /// Structured form or multi-question answer map.
    Form {
        /// Submitted structured payload.
        data: Value,
    },
    /// Dialog dismissed or cancelled by the host UI.
    Dismissed {
        /// Optional dismissal reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Parameters for `dialog.respond`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DialogRespondParams {
    /// Exact correlation ID emitted on the matching `dialog.request` event.
    pub dialog_id: RpcDialogId,
    /// User response payload.
    pub response: RpcDialogResponse,
}

/// Result for `dialog.respond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogRespondResult {
    /// Resolved dialog identifier.
    pub dialog_id: RpcDialogId,
    /// `true` when the response matched an active pending dialog.
    pub accepted: bool,
}

/// Kind of permission choice presented on a `permission.request` event (`R16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcPermissionOptionKind {
    /// Authorize this single bound invocation only.
    AllowOnce,
    /// Authorize for the configured execution context scope (only when severity, capabilities,
    /// and speculation class permit scope-cached approvals per `R6`/`R13`/`R16`).
    AllowAlways,
    /// Deny this invocation.
    RejectOnce,
    /// Hard-deny this invocation.
    RejectAlways,
}

/// Single option offered on a `permission.request` event (`R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPermissionOption {
    /// Stable option identifier echoed in `permission.respond`.
    pub option_id: String,
    /// Human-readable option label.
    pub label: String,
    /// Semantic decision category.
    pub kind: RpcPermissionOptionKind,
}

/// Decision outcome sent by the trusted operator via `permission.respond` (`R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RpcPermissionOutcome {
    /// Operator selected one of the exact `option_id` values offered on `permission.request`.
    Selected {
        /// Offered option identifier.
        option_id: String,
    },
    /// Operator cancelled or dismissed the permission prompt (fails closed to `Denied`).
    Cancelled {
        /// Optional cancellation reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Parameters for `permission.respond` (strictly isolated from `dialog.respond`, `R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRespondParams {
    /// Exact correlation ID emitted on the matching `permission.request` event.
    pub approval_id: RpcApprovalId,
    /// Operator permission outcome.
    pub outcome: RpcPermissionOutcome,
}

/// Result for `permission.respond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRespondResult {
    /// Resolved approval identifier.
    pub approval_id: RpcApprovalId,
    /// `true` when the response matched an active pending approval request.
    pub accepted: bool,
}

/// Brokered authentication status row returned by `auth.status` (`CS-54`, `R19`).
///
/// Holds ONLY opaque [`SecretHandleId`] handles and non-secret metadata — NEVER raw tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcAuthProviderStatus {
    /// Provider identifier (e.g. `"openai"`, `"anthropic"`).
    pub provider: ProviderId,
    /// Whether an active credential is available in the credential broker.
    pub authenticated: bool,
    /// Non-secret account display label or email, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    /// Opaque handle identifying the brokered credential (never raw secret bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<SecretHandleId>,
    /// Optional expiry timestamp in Unix epoch milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Whether this credential supports `auth.rotate`.
    #[serde(default)]
    pub can_rotate: bool,
}

/// Parameters for `auth.status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatusParams {
    /// Optional single provider filter (`None` lists all known providers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderId>,
}

/// Result for `auth.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStatusResult {
    /// Authentication status rows per provider.
    pub providers: Vec<RpcAuthProviderStatus>,
}

/// Login flow mode requested via `auth.login`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcAuthLoginMode {
    /// OAuth PKCE browser authorization flow.
    #[default]
    Browser,
    /// OAuth device-code flow suitable for headless environments.
    DeviceCode,
}

/// Parameters for `auth.login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthLoginParams {
    /// Target provider to authenticate with.
    pub provider: ProviderId,
    /// Desired OAuth login flow mode.
    #[serde(default)]
    pub mode: RpcAuthLoginMode,
}

/// Result for `auth.login` (brokered — never returns raw tokens, `CS-54`, `R19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthLoginResult {
    /// Target provider identifier.
    pub provider: ProviderId,
    /// Whether authentication started or completed.
    pub started: bool,
    /// Optional authorization or device verification URL for the host UI to open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri: Option<String>,
    /// Optional device flow user code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_code: Option<String>,
    /// Opaque handle for the newly acquired brokered credential, if already complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<SecretHandleId>,
}

/// Parameters for `auth.rotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRotateParams {
    /// Target provider whose brokered credential should be refreshed or rotated.
    pub provider: ProviderId,
    /// Optional specific opaque credential handle to rotate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<SecretHandleId>,
}

/// Result for `auth.rotate` (brokered — never returns raw tokens, `CS-54`, `R19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRotateResult {
    /// Target provider identifier.
    pub provider: ProviderId,
    /// Whether the credential was refreshed or rotated.
    pub rotated: bool,
    /// Opaque handle referencing the active credential after rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_handle: Option<SecretHandleId>,
    /// Updated expiry timestamp in Unix epoch milliseconds, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
}
