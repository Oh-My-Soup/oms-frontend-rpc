//! Session and conversation tree management DTOs (`session.*`).

use oms_contracts::{BranchId, EffortPolicy, LeaseEpoch, ModelPresetName, SessionId};
use serde::{Deserialize, Serialize};

use crate::protocol::config::RpcExecutionMode;

/// Parameters for `session.info`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfoParams {
    /// Target session (`None` inspects the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `session.info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfoResult {
    /// Session identifier.
    pub session_id: SessionId,
    /// Currently active conversation branch.
    pub branch_id: BranchId,
    /// Current monotonic lease fencing epoch.
    pub lease_epoch: LeaseEpoch,
    /// Optional user-assigned session label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Whether this session is pinned against pruning sweeps.
    pub pinned: bool,
    /// Active model selector string.
    pub model: String,
    /// Active reasoning effort policy.
    pub effort: EffortPolicy,
    /// Active named model preset, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<ModelPresetName>,
    /// Active execution mode.
    pub mode: RpcExecutionMode,
    /// Whether a turn is currently streaming.
    pub is_streaming: bool,
    /// Total canonical entries on the active branch.
    pub message_count: usize,
    /// Number of queued follow-up prompts.
    pub queued_follow_ups: usize,
}

/// Compact summary row returned by `session.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: SessionId,
    /// Active branch identifier.
    pub branch_id: BranchId,
    /// Optional user label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Whether the session is pinned.
    pub pinned: bool,
    /// Active model identifier.
    pub model: String,
    /// Entry count on the active branch.
    pub message_count: usize,
    /// Last updated timestamp in Unix epoch milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Parameters for `session.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListParams {
    /// Optional maximum number of sessions to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// When `true`, return only pinned sessions.
    #[serde(default)]
    pub pinned_only: bool,
}

/// Result for `session.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListResult {
    /// Matching sessions ordered deterministically.
    pub sessions: Vec<SessionSummary>,
}

/// Parameters for `session.new`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNewParams {
    /// Optional parent session identifier for lineage tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<SessionId>,
    /// Optional initial model selector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional initial session label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Result for `session.new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionNewResult {
    /// Newly created session identifier.
    pub session_id: SessionId,
    /// Initial branch identifier.
    pub branch_id: BranchId,
    /// Initial lease fencing epoch.
    pub lease_epoch: LeaseEpoch,
}

/// Parameters for `session.resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResumeParams {
    /// Session identifier to resume.
    pub session_id: SessionId,
    /// Optional branch within the session to activate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<BranchId>,
}

/// Result for `session.resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResumeResult {
    /// Resumed session identifier.
    pub session_id: SessionId,
    /// Active branch identifier.
    pub branch_id: BranchId,
    /// Acquired lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Canonical entry count on the resumed branch.
    pub message_count: usize,
}

/// Parameters for `session.branch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBranchParams {
    /// Target session (`None` branches the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional entry identifier to branch from (`None` branches from the active leaf).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_entry_id: Option<u64>,
    /// Optional human-readable branch label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Result for `session.branch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBranchResult {
    /// Session identifier.
    pub session_id: SessionId,
    /// Newly created branch identifier.
    pub branch_id: BranchId,
    /// Parent branch identifier.
    pub parent_branch_id: BranchId,
    /// Updated lease epoch.
    pub lease_epoch: LeaseEpoch,
}

/// Parameters for `session.fork`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkParams {
    /// Source session (`None` forks the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional branch within the source session to fork.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_branch_id: Option<BranchId>,
    /// Optional label for the forked session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Result for `session.fork`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkResult {
    /// Newly created forked session identifier.
    pub session_id: SessionId,
    /// Source session identifier.
    pub parent_session_id: SessionId,
    /// Active branch identifier in the forked session.
    pub branch_id: BranchId,
    /// Initial lease epoch in the forked session.
    pub lease_epoch: LeaseEpoch,
}

/// Single node in a session conversation tree returned by `session.tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTreeNode {
    /// Canonical entry identifier.
    pub entry_id: u64,
    /// Parent entry identifier (`None` for root entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_entry_id: Option<u64>,
    /// Branch containing this node.
    pub branch_id: BranchId,
    /// Message role or entry kind label (e.g. `"user"`, `"assistant"`).
    pub role: String,
    /// Optional user-assigned label on this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Short redacted preview excerpt.
    pub preview: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_unix_ms: u64,
}

/// Parameters for `session.tree`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTreeParams {
    /// Target session (`None` inspects the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `session.tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTreeResult {
    /// Inspected session identifier.
    pub session_id: SessionId,
    /// Active branch identifier.
    pub active_branch_id: BranchId,
    /// Active leaf entry identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_entry_id: Option<u64>,
    /// Flat parent-linked list of tree nodes.
    pub nodes: Vec<SessionTreeNode>,
}

/// Parameters for `session.rewind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRewindParams {
    /// Target session (`None` rewinds the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Canonical entry identifier to rewind the active branch pointer to.
    pub target_entry_id: u64,
    /// Whether to attach a summary note for the unwound suffix.
    #[serde(default)]
    pub summarize: bool,
}

/// Result for `session.rewind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRewindResult {
    /// Rewound session identifier.
    pub session_id: SessionId,
    /// Active branch identifier.
    pub branch_id: BranchId,
    /// New active leaf entry identifier.
    pub active_entry_id: u64,
    /// Number of trailing entries excluded after rewind.
    pub dropped_entries: usize,
}

/// Parameters for `session.delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDeleteParams {
    /// Session identifier to permanently delete.
    pub session_id: SessionId,
}

/// Result for `session.delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDeleteResult {
    /// Deleted session identifier.
    pub session_id: SessionId,
    /// Whether the session existed and was deleted.
    pub deleted: bool,
}

/// Parameters for `session.label`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLabelParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional specific entry identifier (`None` labels the session itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<u64>,
    /// New label (`None` clears an existing label).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Result for `session.label`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLabelResult {
    /// Session identifier.
    pub session_id: SessionId,
    /// Entry identifier, if an entry label was modified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<u64>,
    /// Effective label after update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Parameters for `session.pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPinParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Desired pinned state.
    pub pinned: bool,
}

/// Result for `session.pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPinResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Resulting pinned state.
    pub pinned: bool,
}

/// Export format accepted by `session.export`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionExportFormat {
    /// Structured JSON transcript document.
    #[default]
    Json,
    /// Human-readable Markdown transcript.
    Markdown,
    /// Self-contained HTML transcript.
    Html,
}

/// Parameters for `session.export`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionExportParams {
    /// Target session (`None` exports the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Output format (`json`, `markdown`, or `html`).
    #[serde(default)]
    pub format: SessionExportFormat,
}

/// Result for `session.export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionExportResult {
    /// Exported session identifier.
    pub session_id: SessionId,
    /// Export format used.
    pub format: SessionExportFormat,
    /// Redacted exported transcript content.
    pub content: String,
    /// UTF-8 byte length of `content`.
    pub byte_len: usize,
}
