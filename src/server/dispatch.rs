//! Command routing and isolated task execution for [`ServerSession`].

use std::{future::Future, sync::Arc};

use serde::Serialize;
use tokio::task::JoinSet;

use super::{ServerSession, TurnSlot, line_io::OutboundWire};
use crate::{
    error::{MAX_PROMPT_ATTACHMENTS, MAX_TODO_ITEMS, RPC_PROTOCOL_VERSION, RpcError},
    host::{RpcContext, RpcRuntimeHost},
    ids::RpcRequestId,
    protocol::{
        DialogRespondResult, EventFilterResult, HostToolListResult, HostToolRegisterResult,
        HostToolUnregisterResult, HostUriListResult, HostUriRegisterResult,
        HostUriUnregisterResult, PermissionRespondResult, RpcCommand, RpcHelloResult,
        RpcPongResult, RpcRequest, RpcResponse, RpcServerCapabilities,
    },
};

impl<H: RpcRuntimeHost + 'static> ServerSession<H> {
    pub(super) async fn dispatch_request(&mut self, request: RpcRequest) -> Result<(), RpcError> {
        let id = request.id.clone();
        let method = request.method.clone();
        if let Err(error) = request.validate_method() {
            self.wire
                .send_response(RpcResponse::err(id, method, error.to_wire_body()))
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
            RpcCommand::Prompt(params) => {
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
                let turn_key = params.session_id;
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
                let slot = if has_active_turn {
                    None
                } else {
                    let fresh = Arc::new(TurnSlot::new());
                    self.active_turns.insert(turn_key, Arc::clone(&fresh));
                    Some(fresh)
                };
                let host = Arc::clone(&self.host);
                let task_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.push(tokio::spawn(async move {
                    let outcome =
                        run_isolated(async move { host.prompt(params, task_ctx).await }).await;
                    if let Some(turn_slot) = slot {
                        turn_slot.mark_finished();
                    }
                    send_typed_result(&task_wire, id, method, outcome).await;
                }));
                return Ok(());
            }
            RpcCommand::Retry(params) => {
                let turn_key = params.session_id;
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
                let fresh = Arc::new(TurnSlot::new());
                self.active_turns.insert(turn_key, Arc::clone(&fresh));
                let host = Arc::clone(&self.host);
                let task_ctx = self.ctx.clone();
                let task_wire = Arc::clone(&self.wire);
                self.tasks.push(tokio::spawn(async move {
                    let outcome =
                        run_isolated(async move { host.retry(params, task_ctx).await }).await;
                    fresh.mark_finished();
                    send_typed_result(&task_wire, id, method, outcome).await;
                }));
                return Ok(());
            }
            RpcCommand::Compact(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.compact(params, ctx).await
                });
                return Ok(());
            }
            RpcCommand::Shake(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.shake(params, ctx).await
                });
                return Ok(());
            }
            RpcCommand::Handoff(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.handoff(params, ctx).await
                });
                return Ok(());
            }
            RpcCommand::AuthLogin(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.auth_login(params, ctx).await
                });
                return Ok(());
            }
            RpcCommand::AuthRotate(params) => {
                self.spawn_host_call(id, method, move |host, ctx| async move {
                    host.auth_rotate(params, ctx).await
                });
                return Ok(());
            }
            other => {
                let response = self.dispatch_inline(id, method, other).await;
                self.wire.send_response(response).await?;
            }
        }
        Ok(())
    }

    fn spawn_host_call<T, F, Fut>(&mut self, id: Option<RpcRequestId>, method: String, call: F)
    where
        T: Serialize + Send + 'static,
        F: FnOnce(Arc<H>, RpcContext) -> Fut,
        Fut: Future<Output = Result<T, RpcError>> + Send + 'static,
    {
        let future = call(Arc::clone(&self.host), self.ctx.clone());
        let task_wire = Arc::clone(&self.wire);
        self.tasks.push(tokio::spawn(async move {
            let outcome = run_isolated(future).await;
            send_typed_result(&task_wire, id, method, outcome).await;
        }));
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
        &self,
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
                match self.tool_registry.register(params.tools, params.replace) {
                    Ok(registered) => {
                        let snapshot = self.tool_registry.list();
                        let host = Arc::clone(&self.host);
                        let hook_ctx = self.ctx.clone();
                        match run_isolated(async move {
                            host.on_host_tools_changed(snapshot, hook_ctx).await
                        })
                        .await
                        {
                            Ok(()) => {
                                to_response(id, method, Ok(HostToolRegisterResult { registered }))
                            }
                            Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                        }
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::HostToolUnregister(params) => {
                let remaining = self.tool_registry.unregister(&params.names);
                let snapshot = self.tool_registry.list();
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                match run_isolated(
                    async move { host.on_host_tools_changed(snapshot, hook_ctx).await },
                )
                .await
                {
                    Ok(()) => to_response(id, method, Ok(HostToolUnregisterResult { remaining })),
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
                match self.uri_registry.register(params.schemes, params.replace) {
                    Ok(schemes) => {
                        let snapshot = self.uri_registry.list();
                        let host = Arc::clone(&self.host);
                        let hook_ctx = self.ctx.clone();
                        match run_isolated(async move {
                            host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                        })
                        .await
                        {
                            Ok(()) => {
                                to_response(id, method, Ok(HostUriRegisterResult { schemes }))
                            }
                            Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                        }
                    }
                    Err(error) => RpcResponse::err(id, method, error.to_wire_body()),
                }
            }
            RpcCommand::UriUnregister(params) => {
                let remaining = self.uri_registry.unregister(&params.schemes);
                let snapshot = self.uri_registry.list();
                let host = Arc::clone(&self.host);
                let hook_ctx = self.ctx.clone();
                match run_isolated(async move {
                    host.on_host_uri_schemes_changed(snapshot, hook_ctx).await
                })
                .await
                {
                    Ok(()) => to_response(id, method, Ok(HostUriUnregisterResult { remaining })),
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
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_new(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionResume(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_resume(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionBranch(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_branch(params, ctx).await
                })
                .await
            }
            RpcCommand::SessionFork(params) => {
                self.call_inline(id, method, move |host, ctx| async move {
                    host.session_fork(params, ctx).await
                })
                .await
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
                self.call_inline(id, method, move |host, ctx| async move {
                    host.config_set(params, ctx).await
                })
                .await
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
