//! Command routing and isolated task execution for [`ServerSession`].

use std::{
    collections::{BTreeMap, BTreeSet},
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

/// Refuse input that the runtime host would accept and then drop.
fn check_host_support(
    command: &RpcCommand,
    method: &str,
    supported: &RpcServerCapabilities,
) -> Result<(), RpcError> {
    let is_supported = match command {
        RpcCommand::HostToolRegister(_)
        | RpcCommand::HostToolUnregister(_)
        | RpcCommand::HostToolList(_) => supported.host_tools,
        RpcCommand::UriRegister(_) | RpcCommand::UriUnregister(_) | RpcCommand::UriList(_) => {
            supported.host_uris
        }
        RpcCommand::Prompt(params) if !params.attachments.is_empty() && !supported.attachments => {
            return Err(RpcError::protocol(
                RpcErrorCode::NotSupported,
                "`prompt` attachments are not supported by this runtime host",
            ));
        }
        _ => true,
    };

    if !is_supported {
        return Err(RpcError::not_supported(method));
    }
    Ok(())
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

        if let Err(error) = check_host_support(&command, &method, &self.host.capabilities()) {
            self.wire
                .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                .await?;
            return Ok(());
        }

        // Only pure local protocol and reply handlers execute inline on the read loop; every
        // `RpcRuntimeHost` invocation runs in a spawned task so `run_read_loop` remains free to
        // dispatch `permission.respond`, `dialog.respond`, reverse RPC responses, and `abort`
        // without deadlocking.
        match command {
            RpcCommand::RpcHello(params) => {
                let resp = self.handle_hello(id, method, params.protocol_version);
                self.wire.send_response(resp).await?;
            }
            RpcCommand::RpcPing(_) => {
                let resp = to_response(id, method, Ok(RpcPongResult { ok: true }));
                self.wire.send_response(resp).await?;
            }
            RpcCommand::RpcEventFilter(params) => {
                let result = self
                    .wire
                    .set_event_filter(params.events)
                    .map(|events| EventFilterResult { events });
                self.wire
                    .send_response(to_response(id, method, result))
                    .await?;
            }
            RpcCommand::HostToolList(_) => {
                let resp = to_response(
                    id,
                    method,
                    Ok(HostToolListResult {
                        tools: self.tool_registry.list(),
                    }),
                );
                self.wire.send_response(resp).await?;
            }
            RpcCommand::UriList(_) => {
                let resp = to_response(
                    id,
                    method,
                    Ok(HostUriListResult {
                        schemes: self.uri_registry.list(),
                    }),
                );
                self.wire.send_response(resp).await?;
            }
            RpcCommand::DialogRespond(params) => {
                let res = self
                    .dialog_broker
                    .respond(&params.dialog_id, params.response)
                    .map(|()| DialogRespondResult {
                        dialog_id: params.dialog_id,
                        accepted: true,
                    });
                self.wire
                    .send_response(to_response(id, method, res))
                    .await?;
            }
            RpcCommand::PermissionRespond(params) => {
                let res = self
                    .permission_gate
                    .respond(&params.approval_id, params.outcome)
                    .map(|()| PermissionRespondResult {
                        approval_id: params.approval_id,
                        accepted: true,
                    });
                self.wire
                    .send_response(to_response(id, method, res))
                    .await?;
            }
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
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let host = Arc::clone(&self.host);
                let delta_tracker = Arc::new(TurnDeltaTracker::new(Arc::clone(&self.wire)));
                let task_ctx = self
                    .ctx
                    .with_emitter(Arc::clone(&delta_tracker) as Arc<dyn RpcEventEmitter>);
                let task_wire = Arc::clone(&self.wire);
                let fallback = Arc::clone(&self.fallback_active_session);
                let active_turns = Arc::clone(&self.active_turns);
                self.tasks.spawn(async move {
                    let (turn_key, pin_session) = match resolve_turn_session_async(
                        &host,
                        &task_ctx,
                        &fallback,
                        params.session_id,
                    )
                    .await
                    {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            send_typed_result::<()>(
                                &task_wire,
                                id,
                                method,
                                Err(error),
                            )
                            .await;
                            return;
                        }
                    };
                    if pin_session {
                        params.session_id = Some(turn_key);
                    }
                    let turn_guard = match try_acquire_turn_slot(
                        &active_turns,
                        turn_key,
                        params.streaming_behavior.is_some(),
                        "a turn is already active on this session; specify `streaming_behavior` or call `steer`/`follow_up`/`abort`",
                    ) {
                        Ok(guard) => guard,
                        Err(error) => {
                            send_typed_result::<()>(
                                &task_wire,
                                id,
                                method,
                                Err(error),
                            )
                            .await;
                            return;
                        }
                    };
                    let outcome =
                        run_isolated(async move { host.prompt(params, task_ctx).await }).await;
                    flush_completed_turn_deltas(&task_wire, &delta_tracker, turn_key, &turn_guard)
                        .await;
                    drop(turn_guard);
                    send_typed_result(&task_wire, id, method, outcome).await;
                });
            }
            RpcCommand::Retry(mut params) => {
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let host = Arc::clone(&self.host);
                let delta_tracker = Arc::new(TurnDeltaTracker::new(Arc::clone(&self.wire)));
                let task_ctx = self
                    .ctx
                    .with_emitter(Arc::clone(&delta_tracker) as Arc<dyn RpcEventEmitter>);
                let task_wire = Arc::clone(&self.wire);
                let fallback = Arc::clone(&self.fallback_active_session);
                let active_turns = Arc::clone(&self.active_turns);
                self.tasks.spawn(async move {
                    let (turn_key, pin_session) = match resolve_turn_session_async(
                        &host,
                        &task_ctx,
                        &fallback,
                        params.session_id,
                    )
                    .await
                    {
                        Ok(resolved) => resolved,
                        Err(error) => {
                            send_typed_result::<()>(&task_wire, id, method, Err(error)).await;
                            return;
                        }
                    };
                    if pin_session {
                        params.session_id = Some(turn_key);
                    }
                    let turn_guard = match try_acquire_turn_slot(
                        &active_turns,
                        turn_key,
                        false,
                        "cannot retry while a turn is active on this session",
                    ) {
                        Ok(guard) => guard,
                        Err(error) => {
                            send_typed_result::<()>(&task_wire, id, method, Err(error)).await;
                            return;
                        }
                    };
                    let outcome =
                        run_isolated(async move { host.retry(params, task_ctx).await }).await;
                    flush_completed_turn_deltas(&task_wire, &delta_tracker, turn_key, &turn_guard)
                        .await;
                    drop(turn_guard);
                    send_typed_result(&task_wire, id, method, outcome).await;
                });
            }
            RpcCommand::HostToolRegister(params) => {
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let registry = Arc::clone(&self.tool_registry);
                let op_lock = Arc::clone(&self.tool_registry_op_lock);
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let _lock = op_lock.lock().await;
                    let result = match registry.preview_register(params.tools, params.replace) {
                        Ok(candidate) => {
                            let snapshot: Vec<HostToolDefinition> =
                                candidate.values().cloned().collect();
                            match run_isolated(async move {
                                host.on_host_tools_changed(snapshot, hook_ctx).await
                            })
                            .await
                            {
                                Ok(()) => {
                                    let registered = registry.replace_all(candidate);
                                    Ok(HostToolRegisterResult { registered })
                                }
                                Err(error) => Err(error),
                            }
                        }
                        Err(error) => Err(error),
                    };
                    send_typed_result(&task_wire, id, method, result).await;
                });
            }
            RpcCommand::HostToolUnregister(params) => {
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let registry = Arc::clone(&self.tool_registry);
                let op_lock = Arc::clone(&self.tool_registry_op_lock);
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let _lock = op_lock.lock().await;
                    let candidate = registry.preview_unregister(&params.names);
                    let snapshot: Vec<HostToolDefinition> = candidate.values().cloned().collect();
                    let result = match run_isolated(async move {
                        host.on_host_tools_changed(snapshot, hook_ctx).await
                    })
                    .await
                    {
                        Ok(()) => {
                            let remaining = registry.replace_all(candidate);
                            Ok(HostToolUnregisterResult { remaining })
                        }
                        Err(error) => Err(error),
                    };
                    send_typed_result(&task_wire, id, method, result).await;
                });
            }
            RpcCommand::UriRegister(params) => {
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let registry = Arc::clone(&self.uri_registry);
                let op_lock = Arc::clone(&self.uri_registry_op_lock);
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let _lock = op_lock.lock().await;
                    let result = match registry.preview_register(params.schemes, params.replace) {
                        Ok(candidate) => {
                            let snapshot: Vec<HostUriSchemeDefinition> =
                                candidate.values().cloned().collect();
                            match run_isolated(async move {
                                host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                            })
                            .await
                            {
                                Ok(()) => {
                                    let schemes = registry.replace_all(candidate);
                                    Ok(HostUriRegisterResult { schemes })
                                }
                                Err(error) => Err(error),
                            }
                        }
                        Err(error) => Err(error),
                    };
                    send_typed_result(&task_wire, id, method, result).await;
                });
            }
            RpcCommand::UriUnregister(params) => {
                if !self.check_task_capacity(id.as_ref(), &method).await? {
                    return Ok(());
                }
                let registry = Arc::clone(&self.uri_registry);
                let op_lock = Arc::clone(&self.uri_registry_op_lock);
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.spawn(async move {
                    let _lock = op_lock.lock().await;
                    let candidate = registry.preview_unregister(&params.schemes);
                    let snapshot: Vec<HostUriSchemeDefinition> =
                        candidate.values().cloned().collect();
                    let result = match run_isolated(async move {
                        host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                    })
                    .await
                    {
                        Ok(()) => {
                            let remaining = registry.replace_all(candidate);
                            Ok(HostUriUnregisterResult { remaining })
                        }
                        Err(error) => Err(error),
                    };
                    send_typed_result(&task_wire, id, method, result).await;
                });
            }
            RpcCommand::SessionNew(params) => {
                let fallback = Arc::clone(&self.fallback_active_session);
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    let created = host.session_new(params, ctx).await?;
                    *fallback.lock().unwrap_or_else(PoisonError::into_inner) = created.session_id;
                    Ok(created)
                })
                .await?;
            }
            RpcCommand::SessionResume(params) => {
                let fallback = Arc::clone(&self.fallback_active_session);
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    let resumed = host.session_resume(params, ctx).await?;
                    *fallback.lock().unwrap_or_else(PoisonError::into_inner) = resumed.session_id;
                    Ok(resumed)
                })
                .await?;
            }
            RpcCommand::SessionFork(params) => {
                let fallback = Arc::clone(&self.fallback_active_session);
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    let forked = host.session_fork(params, ctx).await?;
                    *fallback.lock().unwrap_or_else(PoisonError::into_inner) = forked.session_id;
                    Ok(forked)
                })
                .await?;
            }
            RpcCommand::ConfigSet(params) => {
                if let Err(error) = validate_config_key(&params.key) {
                    self.wire
                        .send_response(RpcResponse::err(id, method, error.to_wire_body()))
                        .await?;
                    return Ok(());
                }
                let requested_key = params.key.clone();
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    let mut result = host.config_set(params, ctx.clone()).await?;
                    ctx.redact_keyed_value(&requested_key, &mut result.value);
                    ctx.redact_keyed_value(&result.key, &mut result.value);
                    Ok(result)
                })
                .await?;
            }
            RpcCommand::TodoSet(params) => {
                if params.items.len() > MAX_TODO_ITEMS {
                    self.wire
                        .send_response(RpcResponse::err(
                            id,
                            method,
                            RpcError::limit_exceeded(format!(
                                "todo list length {} exceeds maximum {MAX_TODO_ITEMS}",
                                params.items.len()
                            ))
                            .to_wire_body(),
                        ))
                        .await?;
                    return Ok(());
                }
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.todo_set(params, ctx).await
                })
                .await?;
            }
            other => {
                self.spawn_standard_host_command(id, method, other).await?;
            }
        }
        Ok(())
    }

    async fn spawn_standard_host_command(
        &mut self,
        id: Option<RpcRequestId>,
        method: String,
        command: RpcCommand,
    ) -> Result<(), RpcError> {
        macro_rules! dispatch_spawn {
            ($params:ident, $host_fn:ident) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.$host_fn($params, ctx).await
                })
                .await
            };
        }

        match command {
            RpcCommand::Compact(params) => dispatch_spawn!(params, compact),
            RpcCommand::Shake(params) => dispatch_spawn!(params, shake),
            RpcCommand::Handoff(params) => dispatch_spawn!(params, handoff),
            RpcCommand::AuthLogin(params) => dispatch_spawn!(params, auth_login),
            RpcCommand::AuthRotate(params) => dispatch_spawn!(params, auth_rotate),
            RpcCommand::Steer(params) => dispatch_spawn!(params, steer),
            RpcCommand::FollowUp(params) => dispatch_spawn!(params, follow_up),
            RpcCommand::Abort(params) => dispatch_spawn!(params, abort),
            RpcCommand::SessionInfo(params) => dispatch_spawn!(params, session_info),
            RpcCommand::SessionList(params) => dispatch_spawn!(params, session_list),
            RpcCommand::SessionBranch(params) => dispatch_spawn!(params, session_branch),
            RpcCommand::SessionTree(params) => dispatch_spawn!(params, session_tree),
            RpcCommand::SessionRewind(params) => dispatch_spawn!(params, session_rewind),
            RpcCommand::SessionDelete(params) => dispatch_spawn!(params, session_delete),
            RpcCommand::SessionLabel(params) => dispatch_spawn!(params, session_label),
            RpcCommand::SessionPin(params) => dispatch_spawn!(params, session_pin),
            RpcCommand::SessionExport(params) => dispatch_spawn!(params, session_export),
            RpcCommand::ModelList(params) => dispatch_spawn!(params, model_list),
            RpcCommand::ModelSet(params) => dispatch_spawn!(params, model_set),
            RpcCommand::EffortSet(params) => dispatch_spawn!(params, effort_set),
            RpcCommand::PresetList(params) => dispatch_spawn!(params, preset_list),
            RpcCommand::PresetSet(params) => dispatch_spawn!(params, preset_set),
            RpcCommand::ModeSet(params) => dispatch_spawn!(params, mode_set),
            RpcCommand::ConfigGet(params) => dispatch_spawn!(params, config_get),
            RpcCommand::ContextInspect(params) => dispatch_spawn!(params, context_inspect),
            RpcCommand::NotesList(params) => dispatch_spawn!(params, notes_list),
            RpcCommand::NotesAdd(params) => dispatch_spawn!(params, notes_add),
            RpcCommand::NotesRemove(params) => dispatch_spawn!(params, notes_remove),
            RpcCommand::NotesClear(params) => dispatch_spawn!(params, notes_clear),
            RpcCommand::NotesPin(params) => dispatch_spawn!(params, notes_pin),
            RpcCommand::TodoList(params) => dispatch_spawn!(params, todo_list),
            RpcCommand::TodoUpdate(params) => dispatch_spawn!(params, todo_update),
            RpcCommand::TodoClear(params) => dispatch_spawn!(params, todo_clear),
            RpcCommand::SubagentList(params) => dispatch_spawn!(params, subagent_list),
            RpcCommand::SubagentFocus(params) => dispatch_spawn!(params, subagent_focus),
            RpcCommand::SubagentCancel(params) => dispatch_spawn!(params, subagent_cancel),
            RpcCommand::JobsList(params) => dispatch_spawn!(params, jobs_list),
            RpcCommand::JobsCancel(params) => dispatch_spawn!(params, jobs_cancel),
            RpcCommand::AuthStatus(params) => dispatch_spawn!(params, auth_status),
            RpcCommand::RpcHello(_)
            | RpcCommand::RpcPing(_)
            | RpcCommand::RpcEventFilter(_)
            | RpcCommand::HostToolList(_)
            | RpcCommand::UriList(_)
            | RpcCommand::DialogRespond(_)
            | RpcCommand::PermissionRespond(_)
            | RpcCommand::Prompt(_)
            | RpcCommand::Retry(_)
            | RpcCommand::HostToolRegister(_)
            | RpcCommand::HostToolUnregister(_)
            | RpcCommand::UriRegister(_)
            | RpcCommand::UriUnregister(_)
            | RpcCommand::SessionNew(_)
            | RpcCommand::SessionResume(_)
            | RpcCommand::SessionFork(_)
            | RpcCommand::ConfigSet(_)
            | RpcCommand::TodoSet(_) => {
                self.wire
                    .send_response(RpcResponse::err(
                        id,
                        method,
                        RpcError::internal("command was not routed to its primary handler")
                            .to_wire_body(),
                    ))
                    .await
            }
        }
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
                capabilities: self.host.capabilities(),
            }),
        )
    }
}

async fn resolve_turn_session_async<H: RpcRuntimeHost + 'static>(
    host: &Arc<H>,
    ctx: &RpcContext,
    fallback_active_session: &Arc<Mutex<SessionId>>,
    requested: Option<SessionId>,
) -> Result<(SessionId, bool), RpcError> {
    if let Some(sid) = requested {
        return Ok((sid, false));
    }
    let host_clone = Arc::clone(host);
    let ctx_clone = ctx.clone();
    match run_isolated(async move {
        host_clone
            .session_info(SessionInfoParams { session_id: None }, ctx_clone)
            .await
    })
    .await
    {
        Ok(info) => {
            *fallback_active_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = info.session_id;
            Ok((info.session_id, true))
        }
        Err(error) if error.code() == RpcErrorCode::NotSupported => {
            let sid = *fallback_active_session
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Ok((sid, false))
        }
        Err(error) => Err(error),
    }
}

fn try_acquire_turn_slot(
    active_turns: &Mutex<BTreeMap<SessionId, Arc<TurnSlot>>>,
    turn_key: SessionId,
    allow_if_busy: bool,
    busy_message: &'static str,
) -> Result<TurnSlotGuard, RpcError> {
    let mut turns = active_turns.lock().unwrap_or_else(PoisonError::into_inner);
    turns.retain(|_, slot| !slot.is_finished());
    let has_active_turn = turns.get(&turn_key).is_some_and(|slot| !slot.is_finished());
    if has_active_turn && !allow_if_busy {
        return Err(RpcError::session_busy(busy_message));
    }
    let slot = Arc::clone(
        turns
            .entry(turn_key)
            .or_insert_with(|| Arc::new(TurnSlot::new())),
    );
    slot.acquire()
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
