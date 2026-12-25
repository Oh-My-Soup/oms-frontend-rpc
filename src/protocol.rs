//! Typed JSON-line RPC wire envelopes (`RpcFrame`, `RpcRequest`, `RpcResponse`, `RpcEvent`)
//! and full command/event DTO re-exports.

pub mod commands;
pub mod config;
pub mod events;
pub mod host_callbacks;
pub mod runtime;
pub mod session;
pub mod turn;

use oms_contracts::SessionId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use self::{
    commands::{
        METHOD_HOST_TOOL_INVOKE, METHOD_URI_READ, METHOD_URI_WRITE, RpcCommand,
        SUPPORTED_INBOUND_METHODS,
    },
    config::{
        ConfigGetParams, ConfigGetResult, ConfigSetParams, ConfigSetResult, ContextInspectParams,
        ContextInspectResult, ContextSectionUsage, EffortSetParams, EffortSetResult, ModeSetParams,
        ModeSetResult, ModelListParams, ModelListResult, ModelSetParams, ModelSetResult,
        NotesAddParams, NotesAddResult, NotesClearParams, NotesClearResult, NotesListParams,
        NotesListResult, NotesPinParams, NotesPinResult, NotesRemoveParams, NotesRemoveResult,
        PresetListParams, PresetListResult, PresetSetParams, PresetSetResult, RpcExecutionMode,
        RpcModelInfo, RpcTodoItem, RpcTodoStatus, TodoClearParams, TodoClearResult, TodoListParams,
        TodoListResult, TodoSetParams, TodoSetResult, TodoUpdateParams, TodoUpdateResult,
    },
    events::{
        DialogRequestEvent, ErrorEvent, HostCancelEvent, PermissionRequestEvent, RpcDialogKind,
        RpcEventPayload, SessionReadyEvent, SubagentEvent, SubagentEventKind, TextDeltaEvent,
        ThinkingDeltaEvent, ToolEndEvent, ToolProgressEvent, ToolStartEvent, TurnEndEvent,
        TurnStartEvent, UNFILTERABLE_EVENT_NAMES, map_engine_event_to_rpc,
    },
    host_callbacks::{
        HostToolContent, HostToolDefinition, HostToolInvokeParams, HostToolInvokeResult,
        HostToolListParams, HostToolListResult, HostToolRegisterParams, HostToolRegisterResult,
        HostToolUnregisterParams, HostToolUnregisterResult, HostUriListParams, HostUriListResult,
        HostUriReadParams, HostUriReadResult, HostUriRegisterParams, HostUriRegisterResult,
        HostUriSchemeDefinition, HostUriUnregisterParams, HostUriUnregisterResult,
        HostUriWriteParams, HostUriWriteResult,
    },
    runtime::{
        AuthLoginParams, AuthLoginResult, AuthRotateParams, AuthRotateResult, AuthStatusParams,
        AuthStatusResult, DialogRespondParams, DialogRespondResult, JobsCancelParams,
        JobsCancelResult, JobsListParams, JobsListResult, PermissionRespondParams,
        PermissionRespondResult, RpcAuthLoginMode, RpcAuthProviderStatus, RpcDialogResponse,
        RpcJobInfo, RpcJobStatus, RpcPermissionOption, RpcPermissionOptionKind,
        RpcPermissionOutcome, RpcSubagentInfo, RpcSubagentStatus, SubagentCancelParams,
        SubagentCancelResult, SubagentFocusParams, SubagentFocusResult, SubagentListParams,
        SubagentListResult,
    },
    session::{
        SessionBranchParams, SessionBranchResult, SessionDeleteParams, SessionDeleteResult,
        SessionExportFormat, SessionExportParams, SessionExportResult, SessionForkParams,
        SessionForkResult, SessionInfoParams, SessionInfoResult, SessionLabelParams,
        SessionLabelResult, SessionListParams, SessionListResult, SessionNewParams,
        SessionNewResult, SessionPinParams, SessionPinResult, SessionResumeParams,
        SessionResumeResult, SessionRewindParams, SessionRewindResult, SessionSummary,
        SessionTreeNode, SessionTreeParams, SessionTreeResult,
    },
    turn::{
        AbortParams, AbortResult, CompactParams, CompactResult, EventFilterParams,
        EventFilterResult, FollowUpParams, FollowUpResult, HandoffParams, HandoffResult,
        PromptAttachment, PromptParams, PromptResult, RetryParams, RetryResult, RpcHelloParams,
        RpcHelloResult, RpcPingParams, RpcPongResult, RpcServerCapabilities, ShakeParams,
        ShakeResult, SteerParams, SteerResult, StreamingBehavior,
    },
};
use crate::{
    error::{MAX_RPC_METHOD_LEN, RpcError, RpcErrorBody},
    ids::RpcRequestId,
};

/// Bidirectional JSON-line RPC request frame (`"type": "request"`).
///
/// Sent client-to-server for normal commands and server-to-host for reverse RPC callbacks
/// (`host_tool.invoke`, `uri.read`, `uri.write`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    /// Optional request correlation identifier echoed verbatim on the matching [`RpcResponse`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RpcRequestId>,
    /// Canonical dotted or snake-case RPC method name.
    pub method: String,
    /// Structured JSON method parameters (defaults to `Value::Null` when omitted).
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    /// Construct a new [`RpcRequest`] with a correlation identifier and serialized params.
    pub fn new(id: RpcRequestId, method: impl Into<String>, params: Value) -> Self {
        Self {
            id: Some(id),
            method: method.into(),
            params,
        }
    }

    /// Construct a typed [`RpcRequest`] by serializing `params` to JSON.
    pub fn with_typed_params<P: Serialize>(
        id: RpcRequestId,
        method: impl Into<String>,
        params: &P,
    ) -> Result<Self, RpcError> {
        let value = serde_json::to_value(params).map_err(|error| {
            RpcError::invalid_params(format!("serialize params failed: {error}"))
        })?;
        Ok(Self::new(id, method, value))
    }

    /// Validate bounded method name invariants (`CS-37`).
    pub fn validate_method(&self) -> Result<(), RpcError> {
        if self.method.is_empty() {
            return Err(RpcError::invalid_request("RPC `method` must not be empty"));
        }
        if self.method.len() > MAX_RPC_METHOD_LEN {
            return Err(RpcError::invalid_request(format!(
                "RPC `method` length {} exceeds maximum {MAX_RPC_METHOD_LEN}",
                self.method.len()
            )));
        }
        if self.method.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(RpcError::invalid_request(
                "RPC `method` must not contain ASCII control characters",
            ));
        }
        Ok(())
    }

    /// Wrap this request as a wire [`RpcFrame`].
    pub const fn into_frame(self) -> RpcFrame {
        RpcFrame::Request(self)
    }
}

/// Bidirectional JSON-line RPC response frame (`"type": "response"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    /// Correlation identifier copied from the originating [`RpcRequest`], if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RpcRequestId>,
    /// Method name answered by this response.
    pub method: String,
    /// `true` when `result` carries a successful payload; `false` when `error` is populated.
    pub ok: bool,
    /// Serialized success result when `ok == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error body when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorBody>,
}

impl RpcResponse {
    /// Construct a successful [`RpcResponse`].
    pub fn ok(id: Option<RpcRequestId>, method: impl Into<String>, result: Value) -> Self {
        Self {
            id,
            method: method.into(),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    /// Construct a successful [`RpcResponse`] from any serializable payload.
    pub fn ok_typed<T: Serialize>(
        id: Option<RpcRequestId>,
        method: impl Into<String>,
        payload: &T,
    ) -> Result<Self, RpcError> {
        let result = serde_json::to_value(payload).map_err(|error| {
            RpcError::internal(format!("response serialization failed: {error}"))
        })?;
        Ok(Self::ok(id, method, result))
    }

    /// Construct an error [`RpcResponse`].
    pub fn err(id: Option<RpcRequestId>, method: impl Into<String>, error: RpcErrorBody) -> Self {
        Self {
            id,
            method: method.into(),
            ok: false,
            result: None,
            error: Some(error),
        }
    }

    /// Wrap this response as a wire [`RpcFrame`].
    pub const fn into_frame(self) -> RpcFrame {
        RpcFrame::Response(self)
    }
}

/// Sequenced outbound event frame (`"type": "event"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcEvent {
    /// Monotonic per-connection outbound event sequence number (`CS-36` checked arithmetic).
    pub seq: u64,
    /// Optional owning session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    /// Typed event name and payload (`"event"` + `"data"`).
    #[serde(flatten)]
    pub payload: RpcEventPayload,
}

impl RpcEvent {
    /// Construct a new [`RpcEvent`].
    pub const fn new(seq: u64, session_id: Option<SessionId>, payload: RpcEventPayload) -> Self {
        Self {
            seq,
            session_id,
            payload,
        }
    }

    /// Return the canonical event name (e.g. `"text.delta"`, `"permission.request"`).
    pub const fn event_name(&self) -> &'static str {
        self.payload.event_name()
    }

    /// Wrap this event as a wire [`RpcFrame`].
    pub const fn into_frame(self) -> RpcFrame {
        RpcFrame::Event(self)
    }
}

/// Top-level JSON-line wire frame discriminated by `"type"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RpcFrame {
    /// Inbound command or outbound server-to-host reverse RPC call.
    Request(RpcRequest),
    /// Outbound command reply or inbound host reply to a reverse RPC call.
    Response(RpcResponse),
    /// Sequenced outbound runtime event.
    Event(RpcEvent),
}

impl From<RpcRequest> for RpcFrame {
    fn from(request: RpcRequest) -> Self {
        Self::Request(request)
    }
}

impl From<RpcResponse> for RpcFrame {
    fn from(response: RpcResponse) -> Self {
        Self::Response(response)
    }
}

impl From<RpcEvent> for RpcFrame {
    fn from(event: RpcEvent) -> Self {
        Self::Event(event)
    }
}
