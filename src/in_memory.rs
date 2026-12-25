//! Reference in-memory [`RpcRuntimeHost`] implementation ([`InMemoryRpcHost`]) covering the
//! entire headless RPC command surface for integration testing, embedding harnesses, and offline
//! development.

mod config_ops;
mod session_ops;
mod state;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use oms_contracts::{ProviderFinishReason, SessionId};
use oms_sdk::{Clock, SystemClock};

use self::state::{InMemoryState, get_session, get_session_mut, resolve_session_id};
use crate::{
    error::RpcError,
    host::{RpcContext, RpcRuntimeHost},
    protocol::{
        AbortParams, AbortResult, AuthLoginParams, AuthLoginResult, AuthRotateParams,
        AuthRotateResult, AuthStatusParams, AuthStatusResult, CompactParams, CompactResult,
        ConfigGetParams, ConfigGetResult, ConfigSetParams, ConfigSetResult, ContextInspectParams,
        ContextInspectResult, EffortSetParams, EffortSetResult, FollowUpParams, FollowUpResult,
        HandoffParams, HandoffResult, JobsCancelParams, JobsCancelResult, JobsListParams,
        JobsListResult, ModeSetParams, ModeSetResult, ModelListParams, ModelListResult,
        ModelSetParams, ModelSetResult, NotesAddParams, NotesAddResult, NotesClearParams,
        NotesClearResult, NotesListParams, NotesListResult, NotesPinParams, NotesPinResult,
        NotesRemoveParams, NotesRemoveResult, PresetListParams, PresetListResult, PresetSetParams,
        PresetSetResult, PromptParams, PromptResult, RetryParams, RetryResult, RpcEventPayload,
        RpcJobInfo, RpcSubagentInfo, SessionBranchParams, SessionBranchResult, SessionDeleteParams,
        SessionDeleteResult, SessionExportParams, SessionExportResult, SessionForkParams,
        SessionForkResult, SessionInfoParams, SessionInfoResult, SessionLabelParams,
        SessionLabelResult, SessionListParams, SessionListResult, SessionNewParams,
        SessionNewResult, SessionPinParams, SessionPinResult, SessionResumeParams,
        SessionResumeResult, SessionRewindParams, SessionRewindResult, SessionTreeParams,
        SessionTreeResult, ShakeParams, ShakeResult, SteerParams, SteerResult, StreamingBehavior,
        SubagentCancelParams, SubagentCancelResult, SubagentFocusParams, SubagentFocusResult,
        SubagentListParams, SubagentListResult, TextDeltaEvent, ThinkingDeltaEvent,
        TodoClearParams, TodoClearResult, TodoListParams, TodoListResult, TodoSetParams,
        TodoSetResult, TodoUpdateParams, TodoUpdateResult, TurnEndEvent, TurnStartEvent,
    },
};

/// Complete reference [`RpcRuntimeHost`] implementation backed by deterministic in-memory state.
///
/// Supports the full ~50-command RPC surface including sessions, branching, forking, tree
/// inspection, rewinding, notes, todos, presets, subagents, background jobs, and brokered auth.
pub struct InMemoryRpcHost {
    state: Mutex<InMemoryState>,
    clock: Arc<dyn Clock>,
}

impl Default for InMemoryRpcHost {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRpcHost {
    /// Construct a fresh [`InMemoryRpcHost`] seeded with an initial session (`SessionId(1)`),
    /// default models, presets, and brokered provider auth handles.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Construct a fresh [`InMemoryRpcHost`] using an explicit [`oms_sdk::Clock`] (e.g.
    /// `oms_sdk::FixedClock` for deterministic tests).
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let initial_now = clock.now_unix_ms();
        Self {
            state: Mutex::new(InMemoryState::new(initial_now)),
            clock,
        }
    }

    pub(super) fn now_unix_ms(&self) -> u64 {
        self.clock.now_unix_ms()
    }

    /// Seed a tracked subagent for testing `subagent.list|focus|cancel`.
    pub fn insert_subagent(&self, subagent: RpcSubagentInfo) {
        self.lock()
            .subagents
            .insert(subagent.subagent_id.clone(), subagent);
    }

    /// Seed a tracked background job for testing `jobs.list|cancel`.
    pub fn insert_job(&self, job: RpcJobInfo) {
        self.lock().jobs.insert(job.job_id.clone(), job);
    }

    /// Return all steering messages delivered to `session_id`.
    pub fn steering_messages(&self, session_id: SessionId) -> Vec<String> {
        self.lock()
            .sessions
            .get(&session_id)
            .map_or_default(|session| session.steering_inbox.clone())
    }

    fn lock(&self) -> MutexGuard<'_, InMemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct StreamingResetGuard<'a> {
    host: &'a InMemoryRpcHost,
    session_id: SessionId,
    armed: bool,
}

impl<'a> StreamingResetGuard<'a> {
    const fn new(host: &'a InMemoryRpcHost, session_id: SessionId) -> Self {
        Self {
            host,
            session_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StreamingResetGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self.host.lock();
            if let Ok(session) = get_session_mut(&mut state, self.session_id) {
                session.is_streaming = false;
            }
        }
    }
}

#[async_trait]
impl RpcRuntimeHost for InMemoryRpcHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let now = self.now_unix_ms();
        let (session_id, run_id, turn_id, queued) = {
            let mut state = self.lock();
            let sid = resolve_session_id(&state, params.session_id);
            let run_id = state.next_run_id;
            let turn_id = state.next_turn_id;
            let session = get_session_mut(&mut state, sid)?;
            if session.is_streaming {
                match params.streaming_behavior {
                    Some(StreamingBehavior::Steer) => {
                        session.steering_inbox.push(params.text);
                        return Ok(PromptResult {
                            session_id: sid,
                            run_id,
                            turn_id,
                            finish_reason: None,
                            queued: true,
                        });
                    }
                    Some(StreamingBehavior::FollowUp) => {
                        session.follow_ups.push(params.text);
                        return Ok(PromptResult {
                            session_id: sid,
                            run_id,
                            turn_id,
                            finish_reason: None,
                            queued: true,
                        });
                    }
                    None => {
                        return Err(RpcError::session_busy(format!(
                            "session `{sid}` already has a turn in flight"
                        )));
                    }
                }
            }
            state.next_run_id = run_id
                .checked_next()
                .map_err(|_| RpcError::limit_exceeded("run ID counter overflowed"))?;
            state.next_turn_id = turn_id
                .checked_next()
                .map_err(|_| RpcError::limit_exceeded("turn ID counter overflowed"))?;
            let session = get_session_mut(&mut state, sid)?;
            session.is_streaming = true;
            session.last_prompt = Some(params.text.clone());
            session.retry_attempts = 0;
            session.append_entry("user", params.text.clone(), now)?;
            (sid, run_id, turn_id, false)
        };

        let mut streaming_guard = StreamingResetGuard::new(self, session_id);

        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TurnStart(TurnStartEvent { run_id, turn_id }),
        )
        .await?;
        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                run_id,
                turn_id,
                delta: "planning response".to_owned(),
            }),
        )
        .await?;
        let reply = format!("echo: {}", params.text);
        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: reply.clone(),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id,
                turn_id,
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;

        let completed_at = self.now_unix_ms();
        {
            let mut state = self.lock();
            if let Ok(session) = get_session_mut(&mut state, session_id) {
                session.is_streaming = false;
                let _entry = session.append_entry("assistant", reply, completed_at);
            }
        }
        streaming_guard.disarm();

        Ok(PromptResult {
            session_id,
            run_id,
            turn_id,
            finish_reason: Some(ProviderFinishReason::Stop),
            queued,
        })
    }

    async fn steer(&self, params: SteerParams, _ctx: RpcContext) -> Result<SteerResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.steering_inbox.push(params.text);
        Ok(SteerResult {
            accepted: true,
            session_id: sid,
            run_id: params.run_id,
        })
    }

    async fn follow_up(
        &self,
        params: FollowUpParams,
        _ctx: RpcContext,
    ) -> Result<FollowUpResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.follow_ups.push(params.text);
        let queue_len = session.follow_ups.len();
        Ok(FollowUpResult {
            queued: true,
            session_id: sid,
            queue_len,
        })
    }

    async fn abort(&self, params: AbortParams, _ctx: RpcContext) -> Result<AbortResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let was_streaming = session.is_streaming;
        session.is_streaming = false;
        Ok(AbortResult {
            aborted: was_streaming,
            session_id: sid,
        })
    }

    async fn retry(&self, params: RetryParams, ctx: RpcContext) -> Result<RetryResult, RpcError> {
        let (session_id, run_id, turn_id, attempt, prompt_text) = {
            let mut state = self.lock();
            let sid = resolve_session_id(&state, params.session_id);
            let session = get_session(&state, sid)?;
            if session.is_streaming {
                return Err(RpcError::session_busy(format!(
                    "session `{sid}` already has a turn in flight"
                )));
            }
            let Some(prompt_text) = session.last_prompt.clone() else {
                return Err(RpcError::not_found(format!(
                    "session `{sid}` has no prior turn to retry"
                )));
            };
            let run_id = state.next_run_id;
            let turn_id = state.next_turn_id;
            state.next_run_id = run_id
                .checked_next()
                .map_err(|_| RpcError::limit_exceeded("run ID counter overflowed"))?;
            state.next_turn_id = turn_id
                .checked_next()
                .map_err(|_| RpcError::limit_exceeded("turn ID counter overflowed"))?;
            let session = get_session_mut(&mut state, sid)?;
            session.is_streaming = true;
            session.retry_attempts = session.retry_attempts.saturating_add(1);
            (sid, run_id, turn_id, session.retry_attempts, prompt_text)
        };

        let mut streaming_guard = StreamingResetGuard::new(self, session_id);

        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TurnStart(TurnStartEvent { run_id, turn_id }),
        )
        .await?;
        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: format!("retry({attempt}): {prompt_text}"),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(session_id),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id,
                turn_id,
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;

        {
            let mut state = self.lock();
            if let Ok(session) = get_session_mut(&mut state, session_id) {
                session.is_streaming = false;
            }
        }
        streaming_guard.disarm();

        Ok(RetryResult {
            session_id,
            run_id,
            turn_id,
            attempt,
        })
    }

    async fn compact(
        &self,
        params: CompactParams,
        _ctx: RpcContext,
    ) -> Result<CompactResult, RpcError> {
        self.handle_compact(&params)
    }

    async fn shake(&self, params: ShakeParams, _ctx: RpcContext) -> Result<ShakeResult, RpcError> {
        self.handle_shake(&params)
    }

    async fn handoff(
        &self,
        params: HandoffParams,
        _ctx: RpcContext,
    ) -> Result<HandoffResult, RpcError> {
        self.handle_handoff(&params)
    }

    async fn session_info(
        &self,
        params: SessionInfoParams,
        _ctx: RpcContext,
    ) -> Result<SessionInfoResult, RpcError> {
        self.handle_session_info(&params)
    }

    async fn session_list(
        &self,
        params: SessionListParams,
        _ctx: RpcContext,
    ) -> Result<SessionListResult, RpcError> {
        Ok(self.handle_session_list(&params))
    }

    async fn session_new(
        &self,
        params: SessionNewParams,
        ctx: RpcContext,
    ) -> Result<SessionNewResult, RpcError> {
        self.handle_session_new(params, ctx).await
    }

    async fn session_resume(
        &self,
        params: SessionResumeParams,
        _ctx: RpcContext,
    ) -> Result<SessionResumeResult, RpcError> {
        self.handle_session_resume(&params)
    }

    async fn session_branch(
        &self,
        params: SessionBranchParams,
        _ctx: RpcContext,
    ) -> Result<SessionBranchResult, RpcError> {
        self.handle_session_branch(params)
    }

    async fn session_fork(
        &self,
        params: SessionForkParams,
        _ctx: RpcContext,
    ) -> Result<SessionForkResult, RpcError> {
        self.handle_session_fork(params)
    }

    async fn session_tree(
        &self,
        params: SessionTreeParams,
        _ctx: RpcContext,
    ) -> Result<SessionTreeResult, RpcError> {
        self.handle_session_tree(&params)
    }

    async fn session_rewind(
        &self,
        params: SessionRewindParams,
        _ctx: RpcContext,
    ) -> Result<SessionRewindResult, RpcError> {
        self.handle_session_rewind(&params)
    }

    async fn session_delete(
        &self,
        params: SessionDeleteParams,
        _ctx: RpcContext,
    ) -> Result<SessionDeleteResult, RpcError> {
        Ok(self.handle_session_delete(&params))
    }

    async fn session_label(
        &self,
        params: SessionLabelParams,
        _ctx: RpcContext,
    ) -> Result<SessionLabelResult, RpcError> {
        self.handle_session_label(params)
    }

    async fn session_pin(
        &self,
        params: SessionPinParams,
        _ctx: RpcContext,
    ) -> Result<SessionPinResult, RpcError> {
        self.handle_session_pin(&params)
    }

    async fn session_export(
        &self,
        params: SessionExportParams,
        ctx: RpcContext,
    ) -> Result<SessionExportResult, RpcError> {
        self.handle_session_export(&params, &ctx)
    }

    async fn model_list(
        &self,
        params: ModelListParams,
        _ctx: RpcContext,
    ) -> Result<ModelListResult, RpcError> {
        Ok(self.handle_model_list(&params))
    }

    async fn model_set(
        &self,
        params: ModelSetParams,
        _ctx: RpcContext,
    ) -> Result<ModelSetResult, RpcError> {
        self.handle_model_set(params)
    }

    async fn effort_set(
        &self,
        params: EffortSetParams,
        _ctx: RpcContext,
    ) -> Result<EffortSetResult, RpcError> {
        self.handle_effort_set(&params)
    }

    async fn preset_list(
        &self,
        params: PresetListParams,
        _ctx: RpcContext,
    ) -> Result<PresetListResult, RpcError> {
        Ok(self.handle_preset_list(&params))
    }

    async fn preset_set(
        &self,
        params: PresetSetParams,
        _ctx: RpcContext,
    ) -> Result<PresetSetResult, RpcError> {
        self.handle_preset_set(&params)
    }

    async fn mode_set(
        &self,
        params: ModeSetParams,
        _ctx: RpcContext,
    ) -> Result<ModeSetResult, RpcError> {
        self.handle_mode_set(&params)
    }

    async fn config_get(
        &self,
        params: ConfigGetParams,
        _ctx: RpcContext,
    ) -> Result<ConfigGetResult, RpcError> {
        Ok(self.handle_config_get(params))
    }

    async fn config_set(
        &self,
        params: ConfigSetParams,
        _ctx: RpcContext,
    ) -> Result<ConfigSetResult, RpcError> {
        Ok(self.handle_config_set(params))
    }

    async fn context_inspect(
        &self,
        params: ContextInspectParams,
        ctx: RpcContext,
    ) -> Result<ContextInspectResult, RpcError> {
        self.handle_context_inspect(&params, &ctx)
    }

    async fn notes_list(
        &self,
        params: NotesListParams,
        _ctx: RpcContext,
    ) -> Result<NotesListResult, RpcError> {
        self.handle_notes_list(&params)
    }

    async fn notes_add(
        &self,
        params: NotesAddParams,
        _ctx: RpcContext,
    ) -> Result<NotesAddResult, RpcError> {
        self.handle_notes_add(params)
    }

    async fn notes_remove(
        &self,
        params: NotesRemoveParams,
        _ctx: RpcContext,
    ) -> Result<NotesRemoveResult, RpcError> {
        self.handle_notes_remove(params)
    }

    async fn notes_clear(
        &self,
        params: NotesClearParams,
        _ctx: RpcContext,
    ) -> Result<NotesClearResult, RpcError> {
        self.handle_notes_clear(&params)
    }

    async fn notes_pin(
        &self,
        params: NotesPinParams,
        _ctx: RpcContext,
    ) -> Result<NotesPinResult, RpcError> {
        self.handle_notes_pin(&params)
    }

    async fn todo_list(
        &self,
        params: TodoListParams,
        _ctx: RpcContext,
    ) -> Result<TodoListResult, RpcError> {
        self.handle_todo_list(&params)
    }

    async fn todo_set(
        &self,
        params: TodoSetParams,
        _ctx: RpcContext,
    ) -> Result<TodoSetResult, RpcError> {
        self.handle_todo_set(params)
    }

    async fn todo_update(
        &self,
        params: TodoUpdateParams,
        _ctx: RpcContext,
    ) -> Result<TodoUpdateResult, RpcError> {
        self.handle_todo_update(params)
    }

    async fn todo_clear(
        &self,
        params: TodoClearParams,
        _ctx: RpcContext,
    ) -> Result<TodoClearResult, RpcError> {
        self.handle_todo_clear(&params)
    }

    async fn subagent_list(
        &self,
        params: SubagentListParams,
        _ctx: RpcContext,
    ) -> Result<SubagentListResult, RpcError> {
        Ok(self.handle_subagent_list(&params))
    }

    async fn subagent_focus(
        &self,
        params: SubagentFocusParams,
        _ctx: RpcContext,
    ) -> Result<SubagentFocusResult, RpcError> {
        self.handle_subagent_focus(&params)
    }

    async fn subagent_cancel(
        &self,
        params: SubagentCancelParams,
        _ctx: RpcContext,
    ) -> Result<SubagentCancelResult, RpcError> {
        self.handle_subagent_cancel(params)
    }

    async fn jobs_list(
        &self,
        params: JobsListParams,
        _ctx: RpcContext,
    ) -> Result<JobsListResult, RpcError> {
        Ok(self.handle_jobs_list(&params))
    }

    async fn jobs_cancel(
        &self,
        params: JobsCancelParams,
        _ctx: RpcContext,
    ) -> Result<JobsCancelResult, RpcError> {
        self.handle_jobs_cancel(params)
    }

    async fn auth_status(
        &self,
        params: AuthStatusParams,
        _ctx: RpcContext,
    ) -> Result<AuthStatusResult, RpcError> {
        Ok(self.handle_auth_status(params))
    }

    async fn auth_login(
        &self,
        params: AuthLoginParams,
        _ctx: RpcContext,
    ) -> Result<AuthLoginResult, RpcError> {
        self.handle_auth_login(&params)
    }

    async fn auth_rotate(
        &self,
        params: AuthRotateParams,
        _ctx: RpcContext,
    ) -> Result<AuthRotateResult, RpcError> {
        self.handle_auth_rotate(params)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use oms_contracts::SessionId;

    use super::*;
    use crate::{
        bridge::{HostToolRegistry, HostUriRegistry, ReverseRpcBridge, ReverseRpcTransport},
        error::RpcErrorCode,
        protocol::{RpcRequest, SessionInfoParams},
        redaction::RpcSecretRedactor,
        security::{DialogBroker, RpcEventEmitter, RpcPermissionGate, RpcPermissionPolicy},
    };

    struct SwitchableEmitter {
        fail: AtomicBool,
    }

    #[async_trait]
    impl RpcEventEmitter for SwitchableEmitter {
        async fn emit(
            &self,
            _session_id: Option<SessionId>,
            _payload: RpcEventPayload,
        ) -> Result<(), RpcError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(RpcError::Io("simulated emit failure".to_owned()));
            }
            Ok(())
        }
    }

    struct DummyTransport;

    #[async_trait]
    impl ReverseRpcTransport for DummyTransport {
        async fn send_reverse_request(&self, _request: RpcRequest) -> Result<(), RpcError> {
            Ok(())
        }
    }

    fn make_test_ctx(emitter: Arc<dyn RpcEventEmitter>) -> RpcContext {
        let tools = Arc::new(HostToolRegistry::new());
        let uris = Arc::new(HostUriRegistry::new());
        let bridge = Arc::new(ReverseRpcBridge::with_default_timeout(
            Arc::new(DummyTransport),
            Arc::clone(&emitter),
            Arc::clone(&tools),
            Arc::clone(&uris),
        ));
        let dialog = Arc::new(DialogBroker::new(Arc::clone(&emitter)));
        let perm = Arc::new(RpcPermissionGate::new(
            Arc::clone(&emitter),
            RpcPermissionPolicy::default(),
        ));
        RpcContext::new(
            emitter,
            bridge,
            tools,
            uris,
            dialog,
            perm,
            RpcSecretRedactor::empty(),
        )
    }

    #[tokio::test]
    async fn prompt_and_retry_reset_is_streaming_on_emit_error_and_retry_checks_busy_state() {
        let host = InMemoryRpcHost::new();
        let emitter = Arc::new(SwitchableEmitter {
            fail: AtomicBool::new(true),
        });
        let ctx = make_test_ctx(Arc::clone(&emitter) as Arc<dyn RpcEventEmitter>);

        // 1. Prompt fails during emit_event -> must NOT leak is_streaming = true.
        let err = host
            .prompt(
                PromptParams {
                    session_id: Some(SessionId::initial()),
                    text: "first prompt".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: None,
                },
                ctx.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), RpcErrorCode::InternalError);
        let info = host
            .session_info(
                SessionInfoParams {
                    session_id: Some(SessionId::initial()),
                },
                ctx.clone(),
            )
            .await
            .unwrap();
        assert!(!info.is_streaming);

        // 2. Retry fails during emit_event -> must also reset is_streaming = false.
        let retry_err = host
            .retry(
                RetryParams {
                    session_id: Some(SessionId::initial()),
                    reason: None,
                },
                ctx.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(retry_err.code(), RpcErrorCode::InternalError);
        let info_after_retry_err = host
            .session_info(
                SessionInfoParams {
                    session_id: Some(SessionId::initial()),
                },
                ctx.clone(),
            )
            .await
            .unwrap();
        assert!(!info_after_retry_err.is_streaming);

        // 3. When session is actively streaming, retry fails closed with SessionBusy.
        emitter.fail.store(false, Ordering::SeqCst);
        {
            let mut state = host.lock();
            get_session_mut(&mut state, SessionId::initial())
                .unwrap()
                .is_streaming = true;
        }
        let busy_retry = host
            .retry(
                RetryParams {
                    session_id: Some(SessionId::initial()),
                    reason: None,
                },
                ctx.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(busy_retry.code(), RpcErrorCode::SessionBusy);

        // Reset and verify retry succeeds cleanly.
        {
            let mut state = host.lock();
            get_session_mut(&mut state, SessionId::initial())
                .unwrap()
                .is_streaming = false;
        }
        let ok_retry = host
            .retry(
                RetryParams {
                    session_id: Some(SessionId::initial()),
                    reason: None,
                },
                ctx.clone(),
            )
            .await
            .unwrap();
        assert_eq!(ok_retry.attempt, 2);
        let final_info = host
            .session_info(
                SessionInfoParams {
                    session_id: Some(SessionId::initial()),
                },
                ctx,
            )
            .await
            .unwrap();
        assert!(!final_info.is_streaming);
    }
}
