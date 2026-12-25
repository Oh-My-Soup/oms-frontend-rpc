#![forbid(unsafe_code)]
//! OMS v2 Slot 6 Headless JSON-Line Embedding RPC Frontend (`--mode rpc`, RFC-0001 §4.4 Slot 6,
//! `R16`, `R19`, `CS-37`, `CS-54`, `CS-56`).
//!
//! Provides a complete bidirectional newline-delimited JSON protocol for embedding OMS in
//! desktop applications, editors, IDEs, CI harnesses, and multi-agent orchestrators:
//! - [`protocol`]: Typed [`RpcFrame`], [`RpcRequest`], [`RpcResponse`], [`RpcEvent`], full
//!   ~55-command [`RpcCommand`] surface, structured [`RpcEventPayload`] stream, and canonical
//!   `oms_contracts::EngineEvent` mapping.
//! - [`server`]: Async [`RpcServer`] running over any `AsyncBufRead` + `AsyncWrite` with strict
//!   bounded line reading (`CS-37`), request correlation, concurrent turn execution, and graceful
//!   EOF shutdown.
//! - [`host`]: Async [`RpcRuntimeHost`] trait bridging to `oms-engine` / `oms-next` plus
//!   [`RpcContext`] for emitting redacted events and initiating host callbacks.
//! - [`bridge`]: Bounded [`HostToolRegistry`], [`HostUriRegistry`], and bidirectional
//!   [`ReverseRpcBridge`] driving `host_tool.invoke`, `uri.read`, and `uri.write` callbacks.
//! - [`security`]: Fail-closed `R16` [`RpcPermissionGate`] implementing
//!   `oms_sdk::TrustedApprovalChannel`, strictly isolated from non-security [`DialogBroker`].
//! - [`redaction`]: [`RpcSecretRedactor`] combining Verus-verified
//!   `oms_security_runtime::StreamingLiteralRedactor` with deterministic pattern and JSON field
//!   scrubbing (`CS-56`).
//! - [`in_memory`]: Reference [`InMemoryRpcHost`] implementing the full command surface.

pub mod bridge;
pub mod error;
pub mod host;
pub mod ids;
pub mod in_memory;
pub mod protocol;
pub mod redaction;
pub mod security;
pub mod server;

pub use bridge::{HostToolRegistry, HostUriRegistry, ReverseRpcBridge, ReverseRpcTransport};
pub use error::{
    DEFAULT_APPROVAL_TIMEOUT, DEFAULT_DIALOG_TIMEOUT, DEFAULT_REVERSE_RPC_TIMEOUT,
    MAX_ACTIVE_DELTA_STREAMS, MAX_ALLOWED_RPC_LINE_BYTES, MAX_CONCURRENT_RPC_TASKS,
    MAX_EVENT_FILTER_NAMES, MAX_HOST_TOOLS, MAX_HOST_URI_SCHEME_LEN, MAX_HOST_URI_SCHEMES,
    MAX_PENDING_APPROVALS, MAX_PENDING_DIALOGS, MAX_PENDING_REVERSE_REQUESTS,
    MAX_PROMPT_ATTACHMENTS, MAX_RPC_ID_LEN, MAX_RPC_LINE_BYTES, MAX_RPC_METHOD_LEN,
    MAX_RPC_OUTBOUND_QUEUE, MAX_TODO_ITEMS, MIN_ALLOWED_RPC_LINE_BYTES, RPC_PROTOCOL_VERSION,
    RpcError, RpcErrorBody, RpcErrorCode,
};
pub use host::{RpcContext, RpcRuntimeHost};
pub use ids::{
    HostToolName, HostUriScheme, JobId, ProviderId, RpcApprovalId, RpcDialogId, RpcRequestId,
    SubagentId, TodoItemId,
};
pub use in_memory::InMemoryRpcHost;
pub use protocol::{
    AbortParams, AbortResult, AuthLoginParams, AuthLoginResult, AuthRotateParams, AuthRotateResult,
    AuthStatusParams, AuthStatusResult, CompactParams, CompactResult, ConfigGetParams,
    ConfigGetResult, ConfigSetParams, ConfigSetResult, ContextInspectParams, ContextInspectResult,
    ContextSectionUsage, DialogRequestEvent, DialogRespondParams, DialogRespondResult,
    EffortSetParams, EffortSetResult, ErrorEvent, EventFilterParams, EventFilterResult,
    FollowUpParams, FollowUpResult, HandoffParams, HandoffResult, HostCancelEvent, HostToolContent,
    HostToolDefinition, HostToolInvokeParams, HostToolInvokeResult, HostToolListParams,
    HostToolListResult, HostToolRegisterParams, HostToolRegisterResult, HostToolUnregisterParams,
    HostToolUnregisterResult, HostUriListParams, HostUriListResult, HostUriReadParams,
    HostUriReadResult, HostUriRegisterParams, HostUriRegisterResult, HostUriSchemeDefinition,
    HostUriUnregisterParams, HostUriUnregisterResult, HostUriWriteParams, HostUriWriteResult,
    JobsCancelParams, JobsCancelResult, JobsListParams, JobsListResult, METHOD_HOST_TOOL_INVOKE,
    METHOD_URI_READ, METHOD_URI_WRITE, ModeSetParams, ModeSetResult, ModelListParams,
    ModelListResult, ModelSetParams, ModelSetResult, NotesAddParams, NotesAddResult,
    NotesClearParams, NotesClearResult, NotesListParams, NotesListResult, NotesPinParams,
    NotesPinResult, NotesRemoveParams, NotesRemoveResult, PermissionRequestEvent,
    PermissionRespondParams, PermissionRespondResult, PresetListParams, PresetListResult,
    PresetSetParams, PresetSetResult, PromptAttachment, PromptParams, PromptResult, RetryParams,
    RetryResult, RpcAuthLoginMode, RpcAuthProviderStatus, RpcCommand, RpcDialogKind,
    RpcDialogResponse, RpcEvent, RpcEventPayload, RpcExecutionMode, RpcFrame, RpcHelloParams,
    RpcHelloResult, RpcJobInfo, RpcJobStatus, RpcModelInfo, RpcPermissionOption,
    RpcPermissionOptionKind, RpcPermissionOutcome, RpcPingParams, RpcPongResult, RpcRequest,
    RpcResponse, RpcServerCapabilities, RpcSubagentInfo, RpcSubagentStatus, RpcTodoItem,
    RpcTodoStatus, SUPPORTED_INBOUND_METHODS, SessionBranchParams, SessionBranchResult,
    SessionDeleteParams, SessionDeleteResult, SessionExportFormat, SessionExportParams,
    SessionExportResult, SessionForkParams, SessionForkResult, SessionInfoParams,
    SessionInfoResult, SessionLabelParams, SessionLabelResult, SessionListParams,
    SessionListResult, SessionNewParams, SessionNewResult, SessionPinParams, SessionPinResult,
    SessionReadyEvent, SessionResumeParams, SessionResumeResult, SessionRewindParams,
    SessionRewindResult, SessionSummary, SessionTreeNode, SessionTreeParams, SessionTreeResult,
    ShakeParams, ShakeResult, SteerParams, SteerResult, StreamingBehavior, SubagentCancelParams,
    SubagentCancelResult, SubagentEvent, SubagentEventKind, SubagentFocusParams,
    SubagentFocusResult, SubagentListParams, SubagentListResult, TextDeltaEvent,
    ThinkingDeltaEvent, TodoClearParams, TodoClearResult, TodoListParams, TodoListResult,
    TodoSetParams, TodoSetResult, TodoUpdateParams, TodoUpdateResult, ToolEndEvent,
    ToolProgressEvent, ToolStartEvent, TurnEndEvent, TurnStartEvent, UNFILTERABLE_EVENT_NAMES,
    map_engine_event_to_rpc,
};
pub use redaction::{RPC_REDACTION_SENTINEL, RpcSecretRedactor};
pub use security::{
    DialogBroker, DialogPrompt, RpcEventEmitter, RpcPermissionGate, RpcPermissionPolicy,
};
pub use server::{RpcServer, RpcServerConfig};
