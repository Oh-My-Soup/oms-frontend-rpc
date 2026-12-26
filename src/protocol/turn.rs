//! Protocol control (`rpc.*`) and turn control (`prompt`, `steer`, `follow_up`, `abort`, `retry`,
//! `compact`, `shake`, `handoff`) DTOs for the headless JSON-line RPC frontend.

use oms_contracts::{BlobRef, CompactionMode, ProviderFinishReason, RunId, SessionId, TurnId};
use serde::{Deserialize, Serialize};

/// Behavior requested when submitting `prompt` while a turn is already active on the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamingBehavior {
    /// Inject the prompt as a live steering message into the active turn.
    Steer,
    /// Queue the prompt as a follow-up delivered after the active turn yields.
    FollowUp,
}

/// Optional structured attachment accompanying a `prompt` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromptAttachment {
    /// Content-addressed blob reference already stored by the runtime.
    Blob {
        /// Immutable blob reference (`oms_contracts::BlobRef`).
        blob_ref: BlobRef,
        /// MIME media type (e.g. `"image/png"`, `"text/plain"`).
        media_type: String,
        /// Optional human-readable label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Host-owned or workspace URI reference (e.g. `"notion://page/123"`).
    Uri {
        /// Target URI string.
        uri: String,
        /// Optional MIME media type hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        media_type: Option<String>,
    },
}

/// Parameters for `rpc.hello`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcHelloParams {
    /// Protocol version requested by the embedding client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    /// Optional client application name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Optional client application version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
}

/// Capabilities advertised by [`crate::RpcServer`] during `rpc.hello`.
///
/// Everything that needs the runtime host is `false` by default. The host declares what it uses
/// in [`crate::RpcRuntimeHost::capabilities`], and the server refuses the rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one flag in the wire format"
)]
pub struct RpcServerCapabilities {
    /// Supports bidirectional `host_tool.register` and `host_tool.invoke` reverse RPCs.
    pub host_tools: bool,
    /// Supports bidirectional `uri.register`, `uri.read`, and `uri.write` reverse RPCs.
    pub host_uris: bool,
    /// Passes the `attachments` of a `prompt` to the model.
    #[serde(default)]
    pub attachments: bool,
    /// Enforces isolated `R16` `permission.request` / `permission.respond` channel.
    pub trusted_permissions: bool,
    /// Additional advertised feature tokens (e.g. `"dialogs"`, `"event_filtering"`, `"secret_redaction"`).
    #[serde(default)]
    pub features: Vec<String>,
}

impl Default for RpcServerCapabilities {
    fn default() -> Self {
        Self {
            host_tools: false,
            host_uris: false,
            attachments: false,
            trusted_permissions: true,
            features: vec![
                "dialogs".to_owned(),
                "event_filtering".to_owned(),
                "secret_redaction".to_owned(),
            ],
        }
    }
}

/// Result for `rpc.hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcHelloResult {
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Server identifier (`"oms-frontend-rpc"`).
    pub server_name: String,
    /// Server crate version.
    pub server_version: String,
    /// Enforced inbound/outbound maximum JSON-line frame byte cap (`CS-37`).
    pub max_line_bytes: usize,
    /// Advertised protocol feature flags.
    pub capabilities: RpcServerCapabilities,
}

/// Parameters for `rpc.ping`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPingParams {}

/// Result for `rpc.ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcPongResult {
    /// Always `true` when the server is responsive.
    pub ok: bool,
}

/// Parameters for `rpc.event_filter`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFilterParams {
    /// Optional allowlist of event names (`None` resets to streaming all events).
    /// Security-critical `permission.request`, `dialog.request`, and `error` events are never suppressed.
    #[serde(default)]
    pub events: Option<Vec<String>>,
}

/// Result for `rpc.event_filter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFilterResult {
    /// Active normalized event allowlist (`None` when unfiltered).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<String>>,
}

/// Parameters for `prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptParams {
    /// Target session (`None` uses the runtime host's active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// User prompt text.
    pub text: String,
    /// Optional bounded attachments accompanying the prompt.
    #[serde(default)]
    pub attachments: Vec<PromptAttachment>,
    /// Optional behavior if a turn is already streaming on the target session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming_behavior: Option<StreamingBehavior>,
}

/// Result for `prompt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptResult {
    /// Session that executed or queued the prompt.
    pub session_id: SessionId,
    /// Run identifier assigned to the turn.
    pub run_id: RunId,
    /// Turn identifier assigned to the turn.
    pub turn_id: TurnId,
    /// Terminal finish reason when the turn completed inline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<ProviderFinishReason>,
    /// `true` when the prompt was queued onto an in-flight turn rather than starting a fresh turn.
    #[serde(default)]
    pub queued: bool,
}

/// Parameters for `steer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional specific active run to steer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    /// Steering instruction text injected into the running turn.
    pub text: String,
}

/// Result for `steer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerResult {
    /// Whether the steering input was accepted.
    pub accepted: bool,
    /// Target session identifier.
    pub session_id: SessionId,
    /// Active run identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
}

/// Parameters for `follow_up`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowUpParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Follow-up prompt queued for delivery after the active turn yields.
    pub text: String,
}

/// Result for `follow_up`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowUpResult {
    /// Whether the message was queued.
    pub queued: bool,
    /// Target session identifier.
    pub session_id: SessionId,
    /// Total queued follow-up messages after insertion.
    pub queue_len: usize,
}

/// Parameters for `abort`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional specific run to abort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    /// Optional human-readable abort reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result for `abort`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortResult {
    /// Whether an active turn was aborted.
    pub aborted: bool,
    /// Target session identifier.
    pub session_id: SessionId,
}

/// Parameters for `retry`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional diagnostic reason for retrying the last turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result for `retry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryResult {
    /// Session whose last turn was retried.
    pub session_id: SessionId,
    /// Newly created run identifier.
    pub run_id: RunId,
    /// Newly created turn identifier.
    pub turn_id: TurnId,
    /// Retry attempt counter.
    pub attempt: u32,
}

/// Parameters for `compact`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Compaction mode (`oms_contracts::CompactionMode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<CompactionMode>,
    /// Optional custom instructions guiding summarization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
}

/// Result for `compact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactResult {
    /// Compacted session identifier.
    pub session_id: SessionId,
    /// Compaction mode actually executed.
    pub strategy: CompactionMode,
    /// Optional compaction summary text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Estimated context tokens before compaction.
    pub tokens_before: u64,
    /// Estimated context tokens after compaction.
    pub tokens_after: u64,
}

/// Parameters for `shake`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeParams {
    /// Target session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional token budget ceiling for surgical transcript shake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_tokens: Option<u64>,
}

/// Result for `shake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeResult {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Number of non-protected transcript entries trimmed.
    pub removed_entries: usize,
    /// Estimated context tokens before shake.
    pub tokens_before: u64,
    /// Estimated context tokens after shake.
    pub tokens_after: u64,
}

/// Parameters for `handoff`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffParams {
    /// Source session (`None` uses the active session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Optional custom handoff instructions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_instructions: Option<String>,
    /// When `true`, perform deterministic local handoff without calling a remote summarizer.
    #[serde(default)]
    pub local_only: bool,
}

/// Result for `handoff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffResult {
    /// Source session handed off from.
    pub source_session_id: SessionId,
    /// Newly created continuation session identifier.
    pub target_session_id: SessionId,
    /// Generated handoff brief seeded into the continuation session.
    pub summary: String,
}
