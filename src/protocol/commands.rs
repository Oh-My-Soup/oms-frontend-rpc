//! Exhaustive typed [`RpcCommand`] dispatch enum spanning the full headless RPC method surface.

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::{
    error::RpcError,
    protocol::{
        config::{
            ConfigGetParams, ConfigSetParams, ContextInspectParams, EffortSetParams, ModeSetParams,
            ModelListParams, ModelSetParams, NotesAddParams, NotesClearParams, NotesListParams,
            NotesPinParams, NotesRemoveParams, PresetListParams, PresetSetParams, TodoClearParams,
            TodoListParams, TodoSetParams, TodoUpdateParams,
        },
        host_callbacks::{
            HostToolListParams, HostToolRegisterParams, HostToolUnregisterParams,
            HostUriListParams, HostUriRegisterParams, HostUriUnregisterParams,
        },
        runtime::{
            AuthLoginParams, AuthRotateParams, AuthStatusParams, DialogRespondParams,
            JobsCancelParams, JobsListParams, PermissionRespondParams, SubagentCancelParams,
            SubagentFocusParams, SubagentListParams,
        },
        session::{
            SessionBranchParams, SessionDeleteParams, SessionExportParams, SessionForkParams,
            SessionInfoParams, SessionLabelParams, SessionListParams, SessionNewParams,
            SessionPinParams, SessionResumeParams, SessionRewindParams, SessionTreeParams,
        },
        turn::{
            AbortParams, CompactParams, EventFilterParams, FollowUpParams, HandoffParams,
            PromptParams, RetryParams, RpcHelloParams, RpcPingParams, ShakeParams, SteerParams,
        },
    },
};

/// Reverse-RPC method name initiated by the server to invoke a host-owned tool.
pub const METHOD_HOST_TOOL_INVOKE: &str = "host_tool.invoke";

/// Reverse-RPC method name initiated by the server to read a host-owned URI.
pub const METHOD_URI_READ: &str = "uri.read";

/// Reverse-RPC method name initiated by the server to write a writable host-owned URI.
pub const METHOD_URI_WRITE: &str = "uri.write";

/// Exhaustive list of all inbound client-to-server RPC method names supported by [`crate::RpcServer`].
pub const SUPPORTED_INBOUND_METHODS: &[&str] = &[
    // Protocol control
    "rpc.hello",
    "rpc.ping",
    "rpc.event_filter",
    // Turn control
    "prompt",
    "steer",
    "follow_up",
    "abort",
    "retry",
    "compact",
    "shake",
    "handoff",
    // Session & tree
    "session.info",
    "session.list",
    "session.new",
    "session.resume",
    "session.branch",
    "session.fork",
    "session.tree",
    "session.rewind",
    "session.delete",
    "session.label",
    "session.pin",
    "session.export",
    // Models, config, context, notes, todos
    "model.list",
    "model.set",
    "effort.set",
    "preset.list",
    "preset.set",
    "mode.set",
    "config.get",
    "config.set",
    "context.inspect",
    "notes.list",
    "notes.add",
    "notes.remove",
    "notes.clear",
    "notes.pin",
    "todo.list",
    "todo.set",
    "todo.update",
    "todo.clear",
    // Host-owned tools & URI registration
    "host_tool.register",
    "host_tool.unregister",
    "host_tool.list",
    "uri.register",
    "uri.unregister",
    "uri.list",
    // Subagents, jobs, dialogs, permissions & auth
    "subagent.list",
    "subagent.focus",
    "subagent.cancel",
    "jobs.list",
    "jobs.cancel",
    "dialog.respond",
    "permission.respond",
    "auth.status",
    "auth.login",
    "auth.rotate",
];

/// Parsed, strongly typed inbound RPC command.
#[derive(Debug, Clone, PartialEq)]
pub enum RpcCommand {
    // Protocol control
    RpcHello(RpcHelloParams),
    RpcPing(RpcPingParams),
    RpcEventFilter(EventFilterParams),

    // Turn control
    Prompt(PromptParams),
    Steer(SteerParams),
    FollowUp(FollowUpParams),
    Abort(AbortParams),
    Retry(RetryParams),
    Compact(CompactParams),
    Shake(ShakeParams),
    Handoff(HandoffParams),

    // Session & tree
    SessionInfo(SessionInfoParams),
    SessionList(SessionListParams),
    SessionNew(SessionNewParams),
    SessionResume(SessionResumeParams),
    SessionBranch(SessionBranchParams),
    SessionFork(SessionForkParams),
    SessionTree(SessionTreeParams),
    SessionRewind(SessionRewindParams),
    SessionDelete(SessionDeleteParams),
    SessionLabel(SessionLabelParams),
    SessionPin(SessionPinParams),
    SessionExport(SessionExportParams),

    // Models, config, context, notes, todo
    ModelList(ModelListParams),
    ModelSet(ModelSetParams),
    EffortSet(EffortSetParams),
    PresetList(PresetListParams),
    PresetSet(PresetSetParams),
    ModeSet(ModeSetParams),
    ConfigGet(ConfigGetParams),
    ConfigSet(ConfigSetParams),
    ContextInspect(ContextInspectParams),
    NotesList(NotesListParams),
    NotesAdd(NotesAddParams),
    NotesRemove(NotesRemoveParams),
    NotesClear(NotesClearParams),
    NotesPin(NotesPinParams),
    TodoList(TodoListParams),
    TodoSet(TodoSetParams),
    TodoUpdate(TodoUpdateParams),
    TodoClear(TodoClearParams),

    // Host tools & URI registration
    HostToolRegister(HostToolRegisterParams),
    HostToolUnregister(HostToolUnregisterParams),
    HostToolList(HostToolListParams),
    UriRegister(HostUriRegisterParams),
    UriUnregister(HostUriUnregisterParams),
    UriList(HostUriListParams),

    // Subagents, jobs, dialogs, permissions, auth
    SubagentList(SubagentListParams),
    SubagentFocus(SubagentFocusParams),
    SubagentCancel(SubagentCancelParams),
    JobsList(JobsListParams),
    JobsCancel(JobsCancelParams),
    DialogRespond(DialogRespondParams),
    PermissionRespond(PermissionRespondParams),
    AuthStatus(AuthStatusParams),
    AuthLogin(AuthLoginParams),
    AuthRotate(AuthRotateParams),
}

impl RpcCommand {
    /// Canonical wire method name for this command variant.
    pub const fn method_name(&self) -> &'static str {
        match self {
            Self::RpcHello(_) => "rpc.hello",
            Self::RpcPing(_) => "rpc.ping",
            Self::RpcEventFilter(_) => "rpc.event_filter",
            Self::Prompt(_) => "prompt",
            Self::Steer(_) => "steer",
            Self::FollowUp(_) => "follow_up",
            Self::Abort(_) => "abort",
            Self::Retry(_) => "retry",
            Self::Compact(_) => "compact",
            Self::Shake(_) => "shake",
            Self::Handoff(_) => "handoff",
            Self::SessionInfo(_) => "session.info",
            Self::SessionList(_) => "session.list",
            Self::SessionNew(_) => "session.new",
            Self::SessionResume(_) => "session.resume",
            Self::SessionBranch(_) => "session.branch",
            Self::SessionFork(_) => "session.fork",
            Self::SessionTree(_) => "session.tree",
            Self::SessionRewind(_) => "session.rewind",
            Self::SessionDelete(_) => "session.delete",
            Self::SessionLabel(_) => "session.label",
            Self::SessionPin(_) => "session.pin",
            Self::SessionExport(_) => "session.export",
            Self::ModelList(_) => "model.list",
            Self::ModelSet(_) => "model.set",
            Self::EffortSet(_) => "effort.set",
            Self::PresetList(_) => "preset.list",
            Self::PresetSet(_) => "preset.set",
            Self::ModeSet(_) => "mode.set",
            Self::ConfigGet(_) => "config.get",
            Self::ConfigSet(_) => "config.set",
            Self::ContextInspect(_) => "context.inspect",
            Self::NotesList(_) => "notes.list",
            Self::NotesAdd(_) => "notes.add",
            Self::NotesRemove(_) => "notes.remove",
            Self::NotesClear(_) => "notes.clear",
            Self::NotesPin(_) => "notes.pin",
            Self::TodoList(_) => "todo.list",
            Self::TodoSet(_) => "todo.set",
            Self::TodoUpdate(_) => "todo.update",
            Self::TodoClear(_) => "todo.clear",
            Self::HostToolRegister(_) => "host_tool.register",
            Self::HostToolUnregister(_) => "host_tool.unregister",
            Self::HostToolList(_) => "host_tool.list",
            Self::UriRegister(_) => "uri.register",
            Self::UriUnregister(_) => "uri.unregister",
            Self::UriList(_) => "uri.list",
            Self::SubagentList(_) => "subagent.list",
            Self::SubagentFocus(_) => "subagent.focus",
            Self::SubagentCancel(_) => "subagent.cancel",
            Self::JobsList(_) => "jobs.list",
            Self::JobsCancel(_) => "jobs.cancel",
            Self::DialogRespond(_) => "dialog.respond",
            Self::PermissionRespond(_) => "permission.respond",
            Self::AuthStatus(_) => "auth.status",
            Self::AuthLogin(_) => "auth.login",
            Self::AuthRotate(_) => "auth.rotate",
        }
    }

    /// Parse a wire `(method, params)` pair into a typed [`RpcCommand`], failing closed on
    /// unknown methods, reverse-only methods sent inbound, or malformed parameter payloads.
    pub fn parse(method: &str, params: Value) -> Result<Self, RpcError> {
        match method {
            METHOD_HOST_TOOL_INVOKE | METHOD_URI_READ | METHOD_URI_WRITE => {
                Err(RpcError::invalid_request(format!(
                    "`{method}` is a server-to-host reverse RPC method and may not be requested by the client"
                )))
            }
            "rpc.hello" => parse_optional(params).map(Self::RpcHello),
            "rpc.ping" => parse_optional(params).map(Self::RpcPing),
            "rpc.event_filter" => parse_optional(params).map(Self::RpcEventFilter),

            "prompt" => parse_required(params).map(Self::Prompt),
            "steer" => parse_required(params).map(Self::Steer),
            "follow_up" => parse_required(params).map(Self::FollowUp),
            "abort" => parse_optional(params).map(Self::Abort),
            "retry" => parse_optional(params).map(Self::Retry),
            "compact" => parse_optional(params).map(Self::Compact),
            "shake" => parse_optional(params).map(Self::Shake),
            "handoff" => parse_optional(params).map(Self::Handoff),

            "session.info" => parse_optional(params).map(Self::SessionInfo),
            "session.list" => parse_optional(params).map(Self::SessionList),
            "session.new" => parse_optional(params).map(Self::SessionNew),
            "session.resume" => parse_required(params).map(Self::SessionResume),
            "session.branch" => parse_optional(params).map(Self::SessionBranch),
            "session.fork" => parse_optional(params).map(Self::SessionFork),
            "session.tree" => parse_optional(params).map(Self::SessionTree),
            "session.rewind" => parse_required(params).map(Self::SessionRewind),
            "session.delete" => parse_required(params).map(Self::SessionDelete),
            "session.label" => parse_optional(params).map(Self::SessionLabel),
            "session.pin" => parse_required(params).map(Self::SessionPin),
            "session.export" => parse_optional(params).map(Self::SessionExport),

            "model.list" => parse_optional(params).map(Self::ModelList),
            "model.set" => parse_required(params).map(Self::ModelSet),
            "effort.set" => parse_required(params).map(Self::EffortSet),
            "preset.list" => parse_optional(params).map(Self::PresetList),
            "preset.set" => parse_required(params).map(Self::PresetSet),
            "mode.set" => parse_required(params).map(Self::ModeSet),
            "config.get" => parse_optional(params).map(Self::ConfigGet),
            "config.set" => parse_required(params).map(Self::ConfigSet),
            "context.inspect" => parse_optional(params).map(Self::ContextInspect),
            "notes.list" => parse_optional(params).map(Self::NotesList),
            "notes.add" => parse_required(params).map(Self::NotesAdd),
            "notes.remove" => parse_required(params).map(Self::NotesRemove),
            "notes.clear" => parse_optional(params).map(Self::NotesClear),
            "notes.pin" => parse_required(params).map(Self::NotesPin),
            "todo.list" => parse_optional(params).map(Self::TodoList),
            "todo.set" => parse_required(params).map(Self::TodoSet),
            "todo.update" => parse_required(params).map(Self::TodoUpdate),
            "todo.clear" => parse_optional(params).map(Self::TodoClear),

            "host_tool.register" => parse_required(params).map(Self::HostToolRegister),
            "host_tool.unregister" => parse_required(params).map(Self::HostToolUnregister),
            "host_tool.list" => parse_optional(params).map(Self::HostToolList),
            "uri.register" => parse_required(params).map(Self::UriRegister),
            "uri.unregister" => parse_required(params).map(Self::UriUnregister),
            "uri.list" => parse_optional(params).map(Self::UriList),

            "subagent.list" => parse_optional(params).map(Self::SubagentList),
            "subagent.focus" => parse_optional(params).map(Self::SubagentFocus),
            "subagent.cancel" => parse_required(params).map(Self::SubagentCancel),
            "jobs.list" => parse_optional(params).map(Self::JobsList),
            "jobs.cancel" => parse_required(params).map(Self::JobsCancel),
            "dialog.respond" => parse_required(params).map(Self::DialogRespond),
            "permission.respond" => parse_required(params).map(Self::PermissionRespond),
            "auth.status" => parse_optional(params).map(Self::AuthStatus),
            "auth.login" => parse_required(params).map(Self::AuthLogin),
            "auth.rotate" => parse_required(params).map(Self::AuthRotate),

            unknown => Err(RpcError::method_not_found(unknown)),
        }
    }
}

fn parse_required<T: DeserializeOwned>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params)
        .map_err(|error| RpcError::invalid_params(format!("invalid params: {error}")))
}

fn parse_optional<T: DeserializeOwned + Default>(params: Value) -> Result<T, RpcError> {
    if params.is_null() {
        Ok(T::default())
    } else {
        parse_required(params)
    }
}
