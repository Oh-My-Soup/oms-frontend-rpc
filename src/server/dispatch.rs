//! Command routing and isolated task execution for [`ServerSession`].

use std::{
    collections::BTreeSet,
    future::Future,
    sync::{Arc, Mutex, PoisonError},
};

use async_trait::async_trait;
use oms_contracts::{SessionId, TurnId};
use serde::Serialize;
use tokio::task::JoinSet;

use super::{
    ServerSession, TurnSlot, TurnSlotGuard,
    line_io::{OutboundWire, sanitize_error_method},
};
use crate::{
    error::{
        MAX_ACTIVE_DELTA_STREAMS, MAX_CONCURRENT_RPC_TASKS, MAX_PROMPT_ATTACHMENTS, MAX_TODO_ITEMS,
        RPC_PROTOCOL_VERSION, RpcError, RpcErrorCode,
    },
    host::{RpcContext, RpcRuntimeHost},
    ids::RpcRequestId,
    protocol::{
        DialogRespondResult, EventFilterResult, HostToolDefinition, HostToolListResult,
        HostToolRegisterResult, HostToolUnregisterResult, HostUriListResult, HostUriRegisterResult,
        HostUriSchemeDefinition, HostUriUnregisterResult, PermissionRespondResult, RpcCommand,
        RpcEventPayload, RpcHelloResult, RpcPongResult, RpcRequest, RpcResponse,
        RpcServerCapabilities, SessionInfoParams,
    },
    security::RpcEventEmitter,
};

/// Task-scoped event emitter recording `(session_id, turn_id)` pairs that emitted streaming
/// deltas so every completed, failed, or panicked task flushes and evicts its own buffered
/// delta streams cleanly (`CS-37`).
struct TurnDeltaTracker {
    wire: Arc<OutboundWire>,
    tracked: Mutex<BTreeSet<(Option<SessionId>, TurnId)>>,
}

impl TurnDeltaTracker {
    const fn new(wire: Arc<OutboundWire>) -> Self {
        Self {
            wire,
            tracked: Mutex::new(BTreeSet::new()),
        }
    }

    fn record(&self, session_id: Option<SessionId>, turn_id: TurnId) {
        let mut guard = self.tracked.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() < MAX_ACTIVE_DELTA_STREAMS {
            guard.insert((session_id, turn_id));
        }
    }

    fn unrecord(&self, session_id: Option<SessionId>, turn_id: TurnId) {
        let mut guard = self.tracked.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(&(session_id, turn_id));
    }

    fn take_tracked(&self) -> Vec<(Option<SessionId>, TurnId)> {
        let mut guard = self.tracked.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *guard).into_iter().collect()
    }
}

#[async_trait]
impl RpcEventEmitter for TurnDeltaTracker {
    async fn emit(
        &self,
        session_id: Option<SessionId>,
        payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        let delta_turn = match &payload {
            RpcEventPayload::TextDelta(delta) => Some(delta.turn_id),
            RpcEventPayload::ThinkingDelta(delta) => Some(delta.turn_id),
            _ => None,
        };
        let flushed_turn = match &payload {
            RpcEventPayload::TurnEnd(end) => Some(end.turn_id),
            RpcEventPayload::Error(err) => err.turn_id,
            _ => None,
        };
        if let Some(turn_id) = delta_turn {
            self.record(session_id, turn_id);
        }
        let result = self.wire.send_event(session_id, payload).await;
        if let Some(turn_id) = flushed_turn {
            self.unrecord(session_id, turn_id);
        }
        result
    }
}

async fn flush_completed_turn_deltas(
    wire: &OutboundWire,
    tracker: &TurnDeltaTracker,
    turn_key: SessionId,
    turn_guard: &TurnSlotGuard,
) {
    for (session_id, turn_id) in tracker.take_tracked() {
        drop(wire.flush_turn_deltas(session_id, turn_id).await);
    }
    wire.flush_session_deltas_if(Some(turn_key), || turn_guard.is_sole_active())
        .await;
}

impl<H: RpcRuntimeHost + 'static> ServerSession<H> {
    pub(super) async fn dispatch_request(&mut self, request: RpcRequest) -> Result<(), RpcError> {
        let id = request.id.clone();
        let method = request.method.clone();
        if let Err(error) = request.validate_method() {
            self.wire
                .send_response(RpcResponse::err(
                    id,
                    sanitize_error_method(&method),
                    error.to_wire_body(),
                ))
                .await?;
            return Ok(());
        }

        let command = match RpcCommand::parse(&request.method, request.params) {
            Ok(command) => command,
            Err(error) => {
                self.wire
                    .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                    .await?;
                return Ok(());
            }
        };

        // Long-running or callback-capable operations execute in spawned tasks so the read loop
        // stays free to dispatch reverse RPC responses, `permission.respond`, `dialog.respond`,
        // `steer`, `follow_up`, and `abort` without deadlocking.
        match command {
            RpcCommand::Prompt(mut params) => {
                if params.text.trim().is_empty() && params.attachments.is_empty() {
                    self.wire
                        .send_response(RpcResponse::err(
                            id,
                            method,
                            RpcError::invalid_params(
                                "`prompt` requires non-empty `text` or at least one attachment",
                            )
                            .to_wire_body(),
                        ))
                        .await?;
                    return Ok(());
                }
                if params.attachments.len() > MAX_PROMPT_ATTACHMENTS {
                    self.wire
                        .send_response(RpcResponse::err(
                            id,
                            method,
                            RpcError::limit_exceeded(format!(
                                "prompt attachments ({}) exceed maximum {MAX_PROMPT_ATTACHMENTS}",
                                params.attachments.len()
                            ))
                            .to_wire_body(),
                        ))
                        .await?;
                    return Ok(());
                }
                let (turn_key, pin_session) =
                    match self.resolve_turn_session(params.session_id).await {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            self.wire
                                .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                                .await?;
                            return Ok(());
                        }
                    };
                if pin_session {
                    params.session_id = Some(turn_key);
                }
                self.reap_finished_tasks();
                let has_active_turn = self
                    .active_turns
                    .get(&turn_key)
                    .is_some_and(|slot| !slot.is_finished());
                if has_active_turn && params.streaming_behavior.is_none() {
                    self.wire
                        .send_response(RpcResponse::err(
                            id,
                            method,
                            RpcError::session_busy(
                                "a turn is already active on this session; specify `streaming_behavior` or call `steer`/`follow_up`/`abort`",
                            )
                            .to_wire_body(),
                        ))
                        .await?;
                    return Ok(());
                }
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let turn_guard = match self.acquire_turn_slot(turn_key) {
                    Ok(guard) => guard,
                    Err(error) => {
                        self.wire
                            .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                            .await?;
                        return Ok(());
                    }
                };
                let host = Arc::clone(&self.host);
                let delta_tracker = Arc::new(TurnDeltaTracker::new(Arc::clone(&self.wire)));
                let task_ctx = self
                    .ctx
                    .with_emitter(Arc::clone(&delta_tracker) as Arc<dyn RpcEventEmitter>);
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let outcome =
                        run_isolated(async move { host.prompt(params, task_ctx).await }).await;
                    flush_completed_turn_deltas(&task_wire, &delta_tracker, turn_key, &turn_guard)
                        .await;
                    drop(turn_guard);
                    send_typed_result(&task_wire, id, method, outcome).await;
                });
                return Ok(());
            }
            RpcCommand::Retry(mut params) => {
                let (turn_key, pin_session) =
                    match self.resolve_turn_session(params.session_id).await {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            self.wire
                                .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                                .await?;
                            return Ok(());
                        }
                    };
                if pin_session {
                    params.session_id = Some(turn_key);
                }
                self.reap_finished_tasks();
                if self
                    .active_turns
                    .get(&turn_key)
                    .is_some_and(|slot| !slot.is_finished())
                {
                    self.wire
                        .send_response(RpcResponse::err(
                            id,
                            method,
                            RpcError::session_busy(
                                "cannot retry while a turn is active on this session",
                            )
                            .to_wire_body(),
                        ))
                        .await?;
                    return Ok(());
                }
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let turn_guard = match self.acquire_turn_slot(turn_key) {
                    Ok(guard) => guard,
                    Err(error) => {
                        self.wire
                            .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                            .await?;
                        return Ok(());
                    }
                };
                let host = Arc::clone(&self.host);
                let delta_tracker = Arc::new(TurnDeltaTracker::new(Arc::clone(&self.wire)));
                let task_ctx = self
                    .ctx
                    .with_emitter(Arc::clone(&delta_tracker) as Arc<dyn RpcEventEmitter>);
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let outcome =
                        run_isolated(async move { host.retry(params, task_ctx).await }).await;
                    flush_completed_turn_deltas(&task_wire, &delta_tracker, turn_key, &turn_guard)
                        .await;
                    drop(turn_guard);
                    send_typed_result(&task_wire, id, method, outcome).await;
                });
                return Ok(());
            }
            RpcCommand::Compact(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.compact(params, ctx).await
                })
                .await?;
                return Ok(());
            }
            RpcCommand::Shake(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.shake(params, ctx).await
                })
                .await?;
                return Ok(());
            }
            RpcCommand::Handoff(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.handoff(params, ctx).await
                })
                .await?;
                return Ok(());
            }
            RpcCommand::AuthLogin(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.auth_login(params, ctx).await
                })
                .await?;
                return Ok(());
            }
            RpcCommand::AuthRotate(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.auth_rotate(params, ctx).await
                })
                .await?;
                return Ok(());
            }
            other => {
                let response = self.dispatch_inline(id, method, other).await;
                self.wire.send_response(response).await?;
            }
        }
        Ok(())
    }

    async fn resolve_turn_session(
        &mut self,
        requested: Option<SessionId>,
    ) -> Result<(SessionId, bool), RpcError> {
        if let Some(sid) = requested {
            return Ok((sid, false));
        }
        let host = Arc::clone(&self.host);
        let ctx = self.ctx.clone();
        match run_isolated(async move {
            host.session_info(SessionInfoParams { session_id: None }, ctx)
                .await
        })
        .await
        {
            Ok(info) => {
                self.fallback_active_session = info.session_id;
                Ok((info.session_id, true))
            }
            Err(error) if error.code() == RpcErrorCode::NotSupported => {
                Ok((self.fallback_active_session, false))
            }
            Err(error) => Err(error),
        }
    }

    fn acquire_turn_slot(&mut self, turn_key: SessionId) -> Result<TurnSlotGuard, RpcError> {
        let slot = Arc::clone(
            self.active_turns
                .entry(turn_key)
                .or_insert_with(|| Arc::new(TurnSlot::new())),
        );
        slot.acquire()
    }

    async fn check_task_capacity(
        &mut self,
        id: Option<&RpcRequestId>,
        method: &str,
    ) -> Result<bool, RpcError> {
        self.reap_finished_tasks();
        if self.tasks.len() >= MAX_CONCURRENT_RPC_TASKS {
            self.wire
                .send_response(RpcResponse::err(
                    id.cloned(),
                    method.to_owned(),
                    RpcError::limit_exceeded(format!(
                        "maximum concurrent in-flight RPC tasks ({MAX_CONCURRENT_RPC_TASKS}) reached"
                    ))
                    .to_wire_body(),
                ))
                .await?;
            return Ok(false);
        }
        Ok(true)
    }

    async fn spawn_host_call<T, F, Fut>(
        &mut self,
        id: Option<RpcRequestId>,
        method: String,
        call: F,
    ) -> Result<(), RpcError>
    where
        T: Serialize + Send + 'static,
        F: FnOnce(Arc<H>, RpcContext) -> Fut,
        Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
    {
        if !self.check_task_capacity(id.as_ref(), &method).await? {
            return Ok(());
        }
        let delta_tracker = Arc::new(TurnDeltaTracker::new(Arc::clone(&self.wire)));
        let task_ctx = self
            .ctx
            .with_emitter(Arc::clone(&delta_tracker) as Arc<dyn RpcEventEmitter>);
        let future = call(Arc::clone(&self.host), task_ctx);
        let task_wire = Arc::clone(&self.wire);
        self.tasks.spawn(async move {
            let outcome = run_isolated(future).await;
            for (session_id, turn_id) in delta_tracker.take_tracked() {
                drop(task_wire.flush_turn_deltas(session_id, turn_id).await);
            }
            send_typed_result(&task_wire, id, method, outcome).await;
        });
        Ok(())
    }

    async fn call_inline<T, F, Fut>(
        &self,
        id: Option<RpcRequestId>,
        method: String,
        call: F,
    ) -> RpcResponse
    where
        T: Serialize + Send + 'static,
        F: FnOnce(Arc<H>, RpcContext) -> Fut,
        Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
    {
        let future = call(Arc::clone(&self.host), self.ctx.clone());
        to_response(id, method, run_isolated(future).await)
    }

    async fn dispatch_inline(
        &mut self,
        id: Option<RpcRequestId>,
        method: String,
        command: RpcCommand,
    ) -> RpcResponse {
        match command {
            RpcCommand::RpcHello(params) => self.handle_hello(id, method, params.protocol_version),
            RpcCommand::RpcPing(_) => to_response(id, method, Ok(RpcPongResult { ok: true })),
            RpcCommand::RpcEventFilter(params) => {
                let result = self
                    .wire
                    .set_event_filter(params.events)
                    .map(|events| EventFilterResult { events });
                to_response(id, method, result)
            }

            RpcCommand::HostToolRegister(params) => {
                match self
                    .tool_registry
                    .preview_register(params.tools, params.replace)
                {
                    Ok(candidate) => {
                        let snapshot: Vec<HostToolDefinition> =
                            candidate.values().cloned().collect();
                        let host = Arc::clone(&self.host);
                        let hook_ctx = self.ctx.clone();
                        match run_isolated(async move {
                            host.on_host_tools_changed(snapshot, hook_ctx).await
                        })
                        .await
                        {
                            Ok(()) => {
                                let registered = self.tool_registry.replace_all(candidate);
                                to_response(id, method, Ok(HostToolRegisterResult { registered }))
                            }
                            Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                        }
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::HostToolUnregister(params) => {
                let candidate = self.tool_registry.preview_unregister(&params.names);
                let snapshot: Vec<HostToolDefinition> = candidate.values().cloned().collect();
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                match run_isolated(
                    async move { host.on_host_tools_changed(snapshot, hook_ctx).await },
                )
                .await
                {
                    Ok(()) => {
                        let remaining = self.tool_registry.replace_all(candidate);
                        to_response(id, method, Ok(HostToolUnregisterResult { remaining }))
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::HostToolList(_) => to_response(
                id,
                method,
                Ok(HostToolListResult {
                    tools: self.tool_registry.list(),
                }),
            ),
            RpcCommand::UriRegister(params) => {
                match self
                    .uri_registry
                    .preview_register(params.schemes, params.replace)
                {
                    Ok(candidate) => {
                        let snapshot: Vec<HostUriSchemeDefinition> =
                            candidate.values().cloned().collect();
                        let host = Arc::clone(&self.host);
                        let hook_ctx = self.ctx.clone();
                        match run_isolated(async move {
                            host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                        })
                        .await
                        {
                            Ok(()) => {
                                let schemes = self.uri_registry.replace_all(candidate);
                                to_response(id, method, Ok(HostUriRegisterResult { schemes }))
                            }
                            Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                        }
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::UriUnregister(params) => {
                let candidate = self.uri_registry.preview_unregister(&params.schemes);
                let snapshot: Vec<HostUriSchemeDefinition> = candidate.values().cloned().collect();
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                match run_isolated(async move {
                    host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                })
                .await
                {
                    Ok(()) => {
                        let remaining = self.uri_registry.replace_all(candidate);
                        to_response(id, method, Ok(HostUriUnregisterResult { remaining }))
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::UriList(_) => to_response(
                id,
                method,
                Ok(HostUriListResult {
                    schemes: self.uri_registry.list(),
                }),
            ),

            RpcCommand::DialogRespond(params) => {
                let res = self
                    .dialog_broker
                    .respond(&params.dialog_id, params.response)
                    .map(|()| DialogRespondResult {
                        dialog_id: params.dialog_id,
                        accepted: true,
                    });
                to_response(id, method, res)
            }
            RpcCommand::PermissionRespond(params) => {
                let res = self
                    .permission_gate
                    .respond(&params.approval_id, params.outcome)
                    .map(|()| PermissionRespondResult {
                        approval_id: params.approval_id,
                        accepted: true,
                    });
                to_response(id, method, res)
            }

            RpcCommand::Steer(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.steer(params, ctx).await
                })
                .await
            }
            RpcCommand::FollowUp(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.follow_up(params, ctx).await
                })
                .await
            }
            RpcCommand::Abort(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.abort(params, ctx).await
                })
                .await
            }

            RpcCommand::SessionInfo(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_info(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_list(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionNew(params) => {
                let host = Arc::clone(&self.host);
                let ctx = self.ctx.clone();
                let outcome =
                    run_isolated(async move { host.session_new(params, ctx).await }).await;
                if let Ok(ref created) = outcome {
                    self.fallback_active_session = created.session_id;
                }
                to_response(id, method, outcome)
            }
            RpcCommand::SessionResume(params) => {
                let host = Arc::clone(&self.host);
                let ctx = self.ctx.clone();
                let outcome =
                    run_isolated(async move { host.session_resume(params, ctx).await }).await;
                if let Ok(ref resumed) = outcome {
                    self.fallback_active_session = resumed.session_id;
                }
                to_response(id, method, outcome)
            }
            RpcCommand::SessionBranch(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_branch(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionFork(params) => {
                let host = Arc::clone(&self.host);
                let ctx = self.ctx.clone();
                let outcome =
                    run_isolated(async move { host.session_fork(params, ctx).await }).await;
                if let Ok(ref forked) = outcome {
                    self.fallback_active_session = forked.session_id;
                }
                to_response(id, method, outcome)
            }
            RpcCommand::SessionTree(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_tree(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionRewind(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_rewind(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionDelete(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_delete(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionLabel(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_label(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionPin(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_pin(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionExport(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_export(params, ctx).await
                })
                .await
            }

            RpcCommand::ModelList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.model_list(params, ctx).await
                })
                .await
            }
            RpcCommand::ModelSet(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.model_set(params, ctx).await
                })
                .await
            }
            RpcCommand::EffortSet(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.effort_set(params, ctx).await
                })
                .await
            }
            RpcCommand::PresetList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.preset_list(params, ctx).await
                })
                .await
            }
            RpcCommand::PresetSet(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.preset_set(params, ctx).await
                })
                .await
            }
            RpcCommand::ModeSet(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.mode_set(params, ctx).await
                })
                .await
            }
            RpcCommand::ConfigGet(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.config_get(params, ctx).await
                })
                .await
            }
            RpcCommand::ConfigSet(params) => {
                if let Err(error) = validate_config_key(&params.key) {
                    return RpcResponse::err(id, method, error.to_wire_body());
                }
                let requested_key = params.key.clone();
                let host = Arc::clone(&self.host);
                let ctx = self.ctx.clone();
                let mut outcome =
                    run_isolated(async move { host.config_set(params, ctx).await }).await;
                if let Ok(ref mut result) = outcome {
                    self.ctx
                        .redact_keyed_value(&requested_key, &mut result.value);
                    self.ctx.redact_keyed_value(&result.key, &mut result.value);
                }
                to_response(id, method, outcome)
            }
            RpcCommand::ContextInspect(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.context_inspect(params, ctx).await
                })
                .await
            }
            RpcCommand::NotesList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.notes_list(params, ctx).await
                })
                .await
            }
            RpcCommand::NotesAdd(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.notes_add(params, ctx).await
                })
                .await
            }
            RpcCommand::NotesRemove(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.notes_remove(params, ctx).await
                })
                .await
            }
            RpcCommand::NotesClear(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.notes_clear(params, ctx).await
                })
                .await
            }
            RpcCommand::NotesPin(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.notes_pin(params, ctx).await
                })
                .await
            }
            RpcCommand::TodoList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.todo_list(params, ctx).await
                })
                .await
            }
            RpcCommand::TodoSet(params) => {
                if params.items.len() > MAX_TODO_ITEMS {
                    return RpcResponse::err(
                        id,
                        method,
                        RpcError::limit_exceeded(format!(
                            "todo list length {} exceeds maximum {MAX_TODO_ITEMS}",
                            params.items.len()
                        ))
                        .to_wire_body(),
                    );
                }
                self.call_inline(id, method, move |host, ctx| async move {
                    host.todo_set(params, ctx).await
                })
                .await
            }
            RpcCommand::TodoUpdate(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.todo_update(params, ctx).await
                })
                .await
            }
            RpcCommand::TodoClear(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.todo_clear(params, ctx).await
                })
                .await
            }

            RpcCommand::SubagentList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.subagent_list(params, ctx).await
                })
                .await
            }
            RpcCommand::SubagentFocus(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.subagent_focus(params, ctx).await
                })
                .await
            }
            RpcCommand::SubagentCancel(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.subagent_cancel(params, ctx).await
                })
                .await
            }
            RpcCommand::JobsList(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.jobs_list(params, ctx).await
                })
                .await
            }
            RpcCommand::JobsCancel(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.jobs_cancel(params, ctx).await
                })
                .await
            }
            RpcCommand::AuthStatus(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.auth_status(params, ctx).await
                })
                .await
            }

            RpcCommand::Prompt(_)
            | RpcCommand::Retry(_)
            | RpcCommand::Compact(_)
            | RpcCommand::Shake(_)
            | RpcCommand::Handoff(_)
            | RpcCommand::AuthLogin(_)
            | RpcCommand::AuthRotate(_) => RpcResponse::err(
                id,
                method,
                RpcError::internal("command was not routed to async task dispatcher")
                    .to_wire_body(),
            ),
        }
    }

    fn handle_hello(
        &self,
        id: Option<RpcRequestId>,
        method: String,
        requested_version: Option<u32>,
    ) -> RpcResponse {
        if let Some(requested) = requested_version {
            if requested != RPC_PROTOCOL_VERSION {
                return RpcResponse::err(
                    id,
                    method,
                    RpcError::invalid_request(format!(
                        "unsupported RPC protocol version `{requested}` (expected `{RPC_PROTOCOL_VERSION}`)"
                    ))
                    .to_wire_body(),
                );
            }
        }
        to_response(
            id,
            method,
            Ok(RpcHelloResult {
                protocol_version: RPC_PROTOCOL_VERSION,
                server_name: "oms-frontend-rpc".to_owned(),
                server_version: env!("CARGO_PKG_VERSION").to_owned(),
                max_line_bytes: self.max_line_bytes,
                capabilities: RpcServerCapabilities::default(),
            }),
        )
    }
}

fn validate_config_key(key: &str) -> Result<(), RpcError> {
    if key.is_empty() || key.len() > 128 {
        return Err(RpcError::invalid_params(
            "`config.set` key must be between 1 and 128 bytes",
        ));
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(RpcError::invalid_params(
            "`config.set` key must contain only ASCII letters, digits, `.`, `-`, or `_`",
        ));
    }
    Ok(())
}

/// Isolate host handler execution inside its own `JoinSet` task so a panic converts into a
/// structured `internal_error` response rather than hanging the embedding peer.
async fn run_isolated<T, F>(future: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: Future<Output = Result<T, RpcError>> + Send + 'static,
{
    let mut set = JoinSet::new();
    set.spawn(future);
    match set.join_next().await {
        Some(Ok(outcome)) => outcome,
        Some(Err(_)) | None => Err(RpcError::internal(
            "runtime host failed unexpectedly while handling RPC command",
        )),
    }
}

fn to_response<T: Serialize>(
    id: Option<RpcRequestId>,
    method: String,
    result: Result<T, RpcError>,
) -> RpcResponse {
    match result {
        Ok(payload) => match RpcResponse::ok_typed(id.clone(), method.clone(), &payload) {
            Ok(resp) => resp,
            Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
        },
        Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
    }
}

async fn send_typed_result<T: Serialize>(
    wire: &OutboundWire,
    id: Option<RpcRequestId>,
    method: String,
    result: Result<T, RpcError>,
) {
    let response = to_response(id, method, result);
    drop(wire.send_response(response).await);
}
