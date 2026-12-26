//! Model selection, effort/preset/mode controls, configuration, context inspection,
//! session notes (`notes.*`), and todo list (`todo.*`) DTOs.

use std::collections::BTreeMap;

use oms_contracts::{
    EffortPolicy, ModelPreset, ModelPresetName, ModelRole, ServiceTier, SessionId, SessionNote,
    SessionNoteId, ThinkingEffort,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{ProviderId, TodoItemId};

/// High-level session execution mode configured via `mode.set`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcExecutionMode {
    /// Standard interactive agent execution mode.
    #[default]
    Default,
    /// Planning and architectural analysis mode (mutating tools restricted).
    Plan,
    /// Read-only inspection mode.
    ReadOnly,
    /// Low-latency serving lane mode (`ServiceTier::Fast`).
    Fast,
    /// Cost-optimized serving lane mode (`ServiceTier::Slow`).
    Slow,
}

/// Model descriptor returned by `model.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcModelInfo {
    /// Owning provider identifier.
    pub provider: ProviderId,
    /// Canonical model identifier.
    pub model_id: String,
    /// Human-readable display label.
    pub display_name: String,
    /// Maximum context window size in tokens.
    pub context_window: u64,
    /// Supported reasoning effort tiers for this model.
    #[serde(default)]
    pub supported_efforts: Vec<ThinkingEffort>,
    /// Preferred serving tier.
    #[serde(default)]
    pub default_service_tier: ServiceTier,
}

/// Parameters for `model.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelListParams {
    /// Optional provider filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderId>,
    /// Optional substring query matching model ID or display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// Optional result cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Result for `model.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelListResult {
    /// Matching models available to the runtime host.
    pub models: Vec<RpcModelInfo>,
}

/// Parameters for `model.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSetParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional provider identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderId>,
    /// Target model identifier or selector.
    pub model_id: String,
    /// Optional logical model role (`ModelRole::Default` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ModelRole>,
}

/// Result for `model.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSetResult {
    /// Updated session identifier.
    pub session_id: SessionId,
    /// Effective provider identifier, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderId>,
    /// Effective model identifier.
    pub model_id: String,
    /// Logical model role updated.
    pub role: ModelRole,
}

/// Parameters for `effort.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortSetParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Desired reasoning effort policy (`oms_contracts::EffortPolicy`).
    pub policy: EffortPolicy,
}

/// Result for `effort.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffortSetResult {
    /// Updated session identifier.
    pub session_id: SessionId,
    /// Stored effort policy.
    pub policy: EffortPolicy,
    /// Clamped effective [`ThinkingEffort`] for the active model, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_effort: Option<ThinkingEffort>,
}

/// Parameters for `preset.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetListParams {
    /// Optional session whose active preset should be reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `preset.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetListResult {
    /// Available named [`ModelPreset`] entries.
    pub presets: Vec<ModelPreset>,
    /// Currently active preset name on the session, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_preset: Option<ModelPresetName>,
}

/// Parameters for `preset.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSetParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Validated preset name to apply (`oms_contracts::ModelPresetName`).
    pub preset: ModelPresetName,
}

/// Result for `preset.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSetResult {
    /// Updated session identifier.
    pub session_id: SessionId,
    /// Resolved [`ModelPreset`] applied to the session.
    pub preset: ModelPreset,
}

/// Parameters for `mode.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeSetParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Target execution mode.
    pub mode: RpcExecutionMode,
}

/// Result for `mode.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeSetResult {
    /// Updated session identifier.
    pub session_id: SessionId,
    /// Effective execution mode.
    pub mode: RpcExecutionMode,
}

/// Parameters for `config.get`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetParams {
    /// Optional single config key (`None` returns all non-secret runtime config keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Result for `config.get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigGetResult {
    /// Redacted key-value runtime configuration snapshot.
    pub entries: BTreeMap<String, Value>,
}

/// Parameters for `config.set`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigSetParams {
    /// Bounded configuration key (`[a-zA-Z0-9._-]`).
    pub key: String,
    /// New JSON value for `key`.
    pub value: Value,
}

/// Result for `config.set`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigSetResult {
    /// Updated key.
    pub key: String,
    /// Stored value (redacted before wire transmission).
    pub value: Value,
}

/// Token breakdown entry returned by `context.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSectionUsage {
    /// Section label (e.g. `"system"`, `"messages"`, `"notes"`, `"tools"`).
    pub section: String,
    /// Estimated token usage for this section.
    pub estimated_tokens: u64,
    /// Item count contributing to this section.
    pub item_count: usize,
}

/// Parameters for `context.inspect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextInspectParams {
    /// Target session (`None` inspects the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `context.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextInspectResult {
    /// Inspected session identifier.
    pub session_id: SessionId,
    /// Estimated total prompt tokens.
    pub estimated_tokens: u64,
    /// Model context window limit in tokens.
    pub context_window: u64,
    /// Number of canonical transcript entries.
    pub message_count: usize,
    /// Number of active session notes.
    pub note_count: usize,
    /// Number of registered host-owned tools visible to the session.
    pub active_host_tools: usize,
    /// Number of registered host-owned URI schemes visible to the session.
    pub active_uri_schemes: usize,
    /// Per-section token breakdown.
    #[serde(default)]
    pub sections: Vec<ContextSectionUsage>,
}

/// Parameters for `notes.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesListParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `notes.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesListResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Durable session notes (`oms_contracts::SessionNote`).
    pub notes: Vec<SessionNote>,
}

/// Parameters for `notes.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesAddParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Bounded typed note identifier (`oms_contracts::SessionNoteId`).
    pub id: SessionNoteId,
    /// Non-blank bounded note body text.
    pub body: String,
    /// Whether this note is pinned across compaction sweeps.
    #[serde(default)]
    pub pinned: bool,
}

/// Result for `notes.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesAddResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Created or updated [`SessionNote`].
    pub note: SessionNote,
}

/// Parameters for `notes.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesRemoveParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Identifier of the note to remove.
    pub id: SessionNoteId,
}

/// Result for `notes.remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesRemoveResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Note identifier requested for removal.
    pub id: SessionNoteId,
    /// Whether a matching note existed and was removed.
    pub removed: bool,
}

/// Parameters for `notes.clear`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesClearParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// When `false` (default), pinned notes are retained.
    #[serde(default)]
    pub include_pinned: bool,
}

/// Result for `notes.clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesClearResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Count of notes removed.
    pub cleared: usize,
}

/// Parameters for `notes.pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesPinParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Note identifier to pin or unpin.
    pub id: SessionNoteId,
    /// Desired pinned state.
    pub pinned: bool,
}

/// Result for `notes.pin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotesPinResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Updated [`SessionNote`].
    pub note: SessionNote,
}

/// Status of a session todo item.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcTodoStatus {
    /// Not started yet.
    #[default]
    Pending,
    /// Actively being worked on.
    InProgress,
    /// Finished.
    Completed,
    /// Explicitly cancelled or abandoned.
    Cancelled,
}

/// Single task item tracked via `todo.*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcTodoItem {
    /// Bounded todo identifier.
    pub id: TodoItemId,
    /// Short human-readable task title.
    pub title: String,
    /// Current lifecycle status.
    #[serde(default)]
    pub status: RpcTodoStatus,
    /// Optional detail notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Parameters for `todo.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoListParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `todo.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoListResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Ordered todo items for the session.
    pub items: Vec<RpcTodoItem>,
}

/// Parameters for `todo.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoSetParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Complete replacement list of todo items (bounded to [`crate::MAX_TODO_ITEMS`]).
    pub items: Vec<RpcTodoItem>,
}

/// Result for `todo.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoSetResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Stored todo items.
    pub items: Vec<RpcTodoItem>,
}

/// Parameters for `todo.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoUpdateParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Identifier of the todo item to update.
    pub id: TodoItemId,
    /// Updated task status.
    pub status: RpcTodoStatus,
    /// Optional replacement title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Result for `todo.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoUpdateResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Updated todo item.
    pub item: RpcTodoItem,
}

/// Parameters for `todo.clear`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoClearParams {
    /// Target session (`None` targets the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

/// Result for `todo.clear`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoClearResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Number of todo items cleared.
    pub cleared: usize,
}
