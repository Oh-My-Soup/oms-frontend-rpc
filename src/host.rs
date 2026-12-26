//! [`RpcRuntimeHost`] async trait bridging [`crate::RpcServer`] to `oms-engine` / `oms-next`,
//! plus [`RpcContext`] giving runtime handlers direct access to event streaming, host-tool / URI
//! reverse callbacks, non-security dialogs, and the isolated `R16` [`RpcPermissionGate`].

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{ApprovalDecision, ApprovalRequest, EngineEvent, SessionId};
use oms_sdk::{SdkError, TrustedApprovalChannel};
use serde_json::Value;

use crate::{
    bridge::{HostToolRegistry, HostUriRegistry, ReverseRpcBridge},
    error::RpcError,
    protocol::{
        AbortParams, AbortResult, AuthLoginParams, AuthLoginResult, AuthRotateParams,
        AuthRotateResult, AuthStatusParams, AuthStatusResult, CompactParams, CompactResult,
        ConfigGetParams, ConfigGetResult, ConfigSetParams, ConfigSetResult, ContextInspectParams,
        ContextInspectResult, EffortSetParams, EffortSetResult, FollowUpParams, FollowUpResult,
        HandoffParams, HandoffResult, HostToolDefinition, HostToolInvokeParams,
        HostToolInvokeResult, HostUriReadParams, HostUriReadResult, HostUriSchemeDefinition,
        HostUriWriteParams, HostUriWriteResult, JobsCancelParams, JobsCancelResult, JobsListParams,
        JobsListResult, ModeSetParams, ModeSetResult, ModelListParams, ModelListResult,
        ModelSetParams, ModelSetResult, NotesAddParams, NotesAddResult, NotesClearParams,
        NotesClearResult, NotesListParams, NotesListResult, NotesPinParams, NotesPinResult,
        NotesRemoveParams, NotesRemoveResult, PresetListParams, PresetListResult, PresetSetParams,
        PresetSetResult, PromptParams, PromptResult, RetryParams, RetryResult, RpcDialogResponse,
        RpcEventPayload, RpcServerCapabilities, SessionBranchParams, SessionBranchResult,
        SessionDeleteParams, SessionDeleteResult, SessionExportParams, SessionExportResult,
        SessionForkParams, SessionForkResult, SessionInfoParams, SessionInfoResult,
        SessionLabelParams, SessionLabelResult, SessionListParams, SessionListResult,
        SessionNewParams, SessionNewResult, SessionPinParams, SessionPinResult,
        SessionResumeParams, SessionResumeResult, SessionRewindParams, SessionRewindResult,
        SessionTreeParams, SessionTreeResult, ShakeParams, ShakeResult, SteerParams, SteerResult,
        SubagentCancelParams, SubagentCancelResult, SubagentFocusParams, SubagentFocusResult,
        SubagentListParams, SubagentListResult, TodoClearParams, TodoClearResult, TodoListParams,
        TodoListResult, TodoSetParams, TodoSetResult, TodoUpdateParams, TodoUpdateResult,
        map_engine_event_to_rpc,
    },
    redaction::RpcSecretRedactor,
    security::{DialogBroker, DialogPrompt, RpcEventEmitter, RpcPermissionGate},
};

/// Live handle supplied to every [`RpcRuntimeHost`] command handler for emitting redacted events,
/// invoking reverse RPC host callbacks, requesting non-security dialogs, and requesting `R16`
/// capability approvals.
#[derive(Clone)]
pub struct RpcContext {
    emitter: Arc<dyn RpcEventEmitter>,
    reverse_bridge: Arc<ReverseRpcBridge>,
    tool_registry: Arc<HostToolRegistry>,
    uri_registry: Arc<HostUriRegistry>,
    dialog_broker: Arc<DialogBroker>,
    permission_gate: Arc<RpcPermissionGate>,
    redactor: RpcSecretRedactor,
}

impl RpcContext {
    /// Construct a new [`RpcContext`] wired to the server's outbound sink and security brokers.
    pub(crate) fn new(
        emitter: Arc<dyn RpcEventEmitter>,
        reverse_bridge: Arc<ReverseRpcBridge>,
        tool_registry: Arc<HostToolRegistry>,
        uri_registry: Arc<HostUriRegistry>,
        dialog_broker: Arc<DialogBroker>,
        permission_gate: Arc<RpcPermissionGate>,
        redactor: RpcSecretRedactor,
    ) -> Self {
        Self {
            emitter,
            reverse_bridge,
            tool_registry,
            uri_registry,
            dialog_broker,
            permission_gate,
            redactor,
        }
    }

    /// Clone this context while substituting a task-scoped [`RpcEventEmitter`].
    pub(crate) fn with_emitter(&self, emitter: Arc<dyn RpcEventEmitter>) -> Self {
        Self {
            emitter,
            reverse_bridge: Arc::clone(&self.reverse_bridge),
            tool_registry: Arc::clone(&self.tool_registry),
            uri_registry: Arc::clone(&self.uri_registry),
            dialog_broker: Arc::clone(&self.dialog_broker),
            permission_gate: Arc::clone(&self.permission_gate),
            redactor: self.redactor.clone(),
        }
    }

    /// Scrub registered literals and secret patterns using the server's active [`RpcSecretRedactor`].
    pub fn redact_str(&self, input: &str) -> String {
        self.redactor.redact_str(input)
    }

    /// Recursively scrub secret literals, patterns, keys, and sensitive fields from a JSON value.
    pub fn redact_json(&self, value: &mut Value) {
        self.redactor.redact_json(value);
    }

    /// Scrub a JSON value according to its logical key name using the server's active
    /// [`RpcSecretRedactor`].
    pub fn redact_keyed_value(&self, key: &str, value: &mut Value) {
        self.redactor.redact_keyed_value(key, value);
    }

    /// Emit a structured [`RpcEventPayload`] onto the outbound JSON-line stream.
    ///
    /// All outbound events are automatically secret-redacted (`CS-56`).
    pub async fn emit_event(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        self.emitter.emit(session_id, payload).await
    }

    /// Map a canonical [`oms_contracts::EngineEvent`] and emit it onto the outbound stream.
    pub async fn emit_engine_event(&self, event: &EngineEvent) -> Result<(), RpcError> {
        let (session_id, payload) = map_engine_event_to_rpc(event);
        self.emitter.emit(session_id, payload).await
    }

    /// Invoke a host-owned tool registered via `host_tool.register` (`host_tool.invoke` reverse RPC).
    pub async fn invoke_host_tool(
        &self,
        params: HostToolInvokeParams,
    ) -> Result<HostToolInvokeResult, RpcError> {
        self.reverse_bridge.invoke_host_tool(params).await
    }

    /// Read a host-owned URI registered via `uri.register` (`uri.read` reverse RPC).
    pub async fn read_host_uri(
        &self,
        params: HostUriReadParams,
    ) -> Result<HostUriReadResult, RpcError> {
        self.reverse_bridge.read_host_uri(params).await
    }

    /// Write a writable host-owned URI registered via `uri.register` (`uri.write` reverse RPC).
    pub async fn write_host_uri(
        &self,
        params: HostUriWriteParams,
    ) -> Result<HostUriWriteResult, RpcError> {
        self.reverse_bridge.write_host_uri(params).await
    }

    /// Emit a non-security `dialog.request` event and await its correlated `dialog.respond`.
    pub async fn request_dialog(
        &self,
        prompt: DialogPrompt,
    ) -> Result<RpcDialogResponse, RpcError> {
        self.dialog_broker.request_dialog(prompt).await
    }

    /// Request capability approval over the isolated `R16` [`RpcPermissionGate`].
    pub async fn request_permission(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalDecision, SdkError> {
        self.permission_gate.request_approval(request).await
    }

    /// Return the isolated [`RpcPermissionGate`] as a [`TrustedApprovalChannel`] handle suitable
    /// for wiring directly into `oms-runtime::SessionCoordinator`.
    pub fn permission_gate(&self) -> Arc<RpcPermissionGate> {
        Arc::clone(&self.permission_gate)
    }

    /// Snapshot all currently registered host-owned tools.
    pub fn registered_host_tools(&self) -> Vec<HostToolDefinition> {
        self.tool_registry.list()
    }

    /// Snapshot all currently registered host-owned URI schemes.
    pub fn registered_uri_schemes(&self) -> Vec<HostUriSchemeDefinition> {
        self.uri_registry.list()
    }
}

/// Async runtime bridge implemented by `oms-engine` / `oms-next` (or [`crate::InMemoryRpcHost`])
/// to serve the full headless JSON-line RPC command surface.
///
/// Every method defaults to failing closed with [`crate::RpcErrorCode::NotSupported`] (`CS-34`) so
/// hosts that intentionally omit a capability surface refuse cleanly rather than succeeding.
#[async_trait]
pub trait RpcRuntimeHost: Send + Sync {
    /// What this host does with input from the client, advertised in `rpc.hello`.
    ///
    /// The server refuses host tools, host URIs, and prompt attachments with
    /// [`crate::RpcErrorCode::NotSupported`] unless they are declared here.
    fn capabilities(&self) -> RpcServerCapabilities {
        RpcServerCapabilities::default()
    }

    // ------------------------------------------------------------------------
    // Turn control
    // ------------------------------------------------------------------------

    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("prompt"))
    }

    async fn steer(&self, params: SteerParams, ctx: RpcContext) -> Result<SteerResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("steer"))
    }

    async fn follow_up(
        &self,
        params: FollowUpParams,
        ctx: RpcContext,
    ) -> Result<FollowUpResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("follow_up"))
    }

    async fn abort(&self, params: AbortParams, ctx: RpcContext) -> Result<AbortResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("abort"))
    }

    async fn retry(&self, params: RetryParams, ctx: RpcContext) -> Result<RetryResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("retry"))
    }

    async fn compact(
        &self,
        params: CompactParams,
        ctx: RpcContext,
    ) -> Result<CompactResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("compact"))
    }

    async fn shake(&self, params: ShakeParams, ctx: RpcContext) -> Result<ShakeResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("shake"))
    }

    async fn handoff(
        &self,
        params: HandoffParams,
        ctx: RpcContext,
    ) -> Result<HandoffResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("handoff"))
    }

    // ------------------------------------------------------------------------
    // Session & conversation tree
    // ------------------------------------------------------------------------

    async fn session_info(
        &self,
        params: SessionInfoParams,
        ctx: RpcContext,
    ) -> Result<SessionInfoResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.info"))
    }

    async fn session_list(
        &self,
        params: SessionListParams,
        ctx: RpcContext,
    ) -> Result<SessionListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.list"))
    }

    async fn session_new(
        &self,
        params: SessionNewParams,
        ctx: RpcContext,
    ) -> Result<SessionNewResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.new"))
    }

    async fn session_resume(
        &self,
        params: SessionResumeParams,
        ctx: RpcContext,
    ) -> Result<SessionResumeResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.resume"))
    }

    async fn session_branch(
        &self,
        params: SessionBranchParams,
        ctx: RpcContext,
    ) -> Result<SessionBranchResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.branch"))
    }

    async fn session_fork(
        &self,
        params: SessionForkParams,
        ctx: RpcContext,
    ) -> Result<SessionForkResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.fork"))
    }

    async fn session_tree(
        &self,
        params: SessionTreeParams,
        ctx: RpcContext,
    ) -> Result<SessionTreeResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.tree"))
    }

    async fn session_rewind(
        &self,
        params: SessionRewindParams,
        ctx: RpcContext,
    ) -> Result<SessionRewindResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.rewind"))
    }

    async fn session_delete(
        &self,
        params: SessionDeleteParams,
        ctx: RpcContext,
    ) -> Result<SessionDeleteResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.delete"))
    }

    async fn session_label(
        &self,
        params: SessionLabelParams,
        ctx: RpcContext,
    ) -> Result<SessionLabelResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.label"))
    }

    async fn session_pin(
        &self,
        params: SessionPinParams,
        ctx: RpcContext,
    ) -> Result<SessionPinResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.pin"))
    }

    async fn session_export(
        &self,
        params: SessionExportParams,
        ctx: RpcContext,
    ) -> Result<SessionExportResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("session.export"))
    }

    // ------------------------------------------------------------------------
    // Models, configuration, context, notes & todos
    // ------------------------------------------------------------------------

    async fn model_list(
        &self,
        params: ModelListParams,
        ctx: RpcContext,
    ) -> Result<ModelListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("model.list"))
    }

    async fn model_set(
        &self,
        params: ModelSetParams,
        ctx: RpcContext,
    ) -> Result<ModelSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("model.set"))
    }

    async fn effort_set(
        &self,
        params: EffortSetParams,
        ctx: RpcContext,
    ) -> Result<EffortSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("effort.set"))
    }

    async fn preset_list(
        &self,
        params: PresetListParams,
        ctx: RpcContext,
    ) -> Result<PresetListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("preset.list"))
    }

    async fn preset_set(
        &self,
        params: PresetSetParams,
        ctx: RpcContext,
    ) -> Result<PresetSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("preset.set"))
    }

    async fn mode_set(
        &self,
        params: ModeSetParams,
        ctx: RpcContext,
    ) -> Result<ModeSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("mode.set"))
    }

    async fn config_get(
        &self,
        params: ConfigGetParams,
        ctx: RpcContext,
    ) -> Result<ConfigGetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("config.get"))
    }

    async fn config_set(
        &self,
        params: ConfigSetParams,
        ctx: RpcContext,
    ) -> Result<ConfigSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("config.set"))
    }

    async fn context_inspect(
        &self,
        params: ContextInspectParams,
        ctx: RpcContext,
    ) -> Result<ContextInspectResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("context.inspect"))
    }

    async fn notes_list(
        &self,
        params: NotesListParams,
        ctx: RpcContext,
    ) -> Result<NotesListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("notes.list"))
    }

    async fn notes_add(
        &self,
        params: NotesAddParams,
        ctx: RpcContext,
    ) -> Result<NotesAddResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("notes.add"))
    }

    async fn notes_remove(
        &self,
        params: NotesRemoveParams,
        ctx: RpcContext,
    ) -> Result<NotesRemoveResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("notes.remove"))
    }

    async fn notes_clear(
        &self,
        params: NotesClearParams,
        ctx: RpcContext,
    ) -> Result<NotesClearResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("notes.clear"))
    }

    async fn notes_pin(
        &self,
        params: NotesPinParams,
        ctx: RpcContext,
    ) -> Result<NotesPinResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("notes.pin"))
    }

    async fn todo_list(
        &self,
        params: TodoListParams,
        ctx: RpcContext,
    ) -> Result<TodoListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("todo.list"))
    }

    async fn todo_set(
        &self,
        params: TodoSetParams,
        ctx: RpcContext,
    ) -> Result<TodoSetResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("todo.set"))
    }

    async fn todo_update(
        &self,
        params: TodoUpdateParams,
        ctx: RpcContext,
    ) -> Result<TodoUpdateResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("todo.update"))
    }

    async fn todo_clear(
        &self,
        params: TodoClearParams,
        ctx: RpcContext,
    ) -> Result<TodoClearResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("todo.clear"))
    }

    // ------------------------------------------------------------------------
    // Host-owned tools & URI scheme change hooks
    // ------------------------------------------------------------------------

    /// Invoked whenever `host_tool.register` or `host_tool.unregister` updates the tool surface.
    async fn on_host_tools_changed(
        &self,
        tools: Vec<HostToolDefinition>,
        ctx: RpcContext,
    ) -> Result<(), RpcError> {
        let _ = (tools, ctx);
        Ok(())
    }

    /// Invoked whenever `uri.register` or `uri.unregister` updates the registered URI schemes.
    async fn on_host_uri_schemes_changed(
        &self,
        schemes: Vec<HostUriSchemeDefinition>,
        ctx: RpcContext,
    ) -> Result<(), RpcError> {
        let _ = (schemes, ctx);
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Subagents, background jobs & OAuth/brokered auth
    // ------------------------------------------------------------------------

    async fn subagent_list(
        &self,
        params: SubagentListParams,
        ctx: RpcContext,
    ) -> Result<SubagentListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("subagent.list"))
    }

    async fn subagent_focus(
        &self,
        params: SubagentFocusParams,
        ctx: RpcContext,
    ) -> Result<SubagentFocusResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("subagent.focus"))
    }

    async fn subagent_cancel(
        &self,
        params: SubagentCancelParams,
        ctx: RpcContext,
    ) -> Result<SubagentCancelResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("subagent.cancel"))
    }

    async fn jobs_list(
        &self,
        params: JobsListParams,
        ctx: RpcContext,
    ) -> Result<JobsListResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("jobs.list"))
    }

    async fn jobs_cancel(
        &self,
        params: JobsCancelParams,
        ctx: RpcContext,
    ) -> Result<JobsCancelResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("jobs.cancel"))
    }

    async fn auth_status(
        &self,
        params: AuthStatusParams,
        ctx: RpcContext,
    ) -> Result<AuthStatusResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("auth.status"))
    }

    async fn auth_login(
        &self,
        params: AuthLoginParams,
        ctx: RpcContext,
    ) -> Result<AuthLoginResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("auth.login"))
    }

    async fn auth_rotate(
        &self,
        params: AuthRotateParams,
        ctx: RpcContext,
    ) -> Result<AuthRotateResult, RpcError> {
        let _ = (params, ctx);
        Err(RpcError::not_supported("auth.rotate"))
    }
}
