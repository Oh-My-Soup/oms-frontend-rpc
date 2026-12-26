//! Model, config, context, notes, todo, subagent, job, and brokered auth operations for
//! [`InMemoryRpcHost`].

use std::collections::BTreeMap;

use oms_contracts::{MAX_SESSION_NOTES, ModelRole, SecretHandleId, SessionNote, ThinkingEffort};

use super::{
    InMemoryRpcHost,
    state::{get_session, get_session_mut, resolve_session_id},
};
use crate::{
    error::{MAX_TODO_ITEMS, RpcError},
    host::RpcContext,
    protocol::{
        AuthLoginParams, AuthLoginResult, AuthRotateParams, AuthRotateResult, AuthStatusParams,
        AuthStatusResult, ConfigGetParams, ConfigGetResult, ConfigSetParams, ConfigSetResult,
        ContextInspectParams, ContextInspectResult, ContextSectionUsage, EffortSetParams,
        EffortSetResult, JobsCancelParams, JobsCancelResult, JobsListParams, JobsListResult,
        ModeSetParams, ModeSetResult, ModelListParams, ModelListResult, ModelSetParams,
        ModelSetResult, NotesAddParams, NotesAddResult, NotesClearParams, NotesClearResult,
        NotesListParams, NotesListResult, NotesPinParams, NotesPinResult, NotesRemoveParams,
        NotesRemoveResult, PresetListParams, PresetListResult, PresetSetParams, PresetSetResult,
        RpcAuthProviderStatus, RpcJobStatus, RpcModelInfo, RpcSubagentStatus, SubagentCancelParams,
        SubagentCancelResult, SubagentFocusParams, SubagentFocusResult, SubagentListParams,
        SubagentListResult, TodoClearParams, TodoClearResult, TodoListParams, TodoListResult,
        TodoSetParams, TodoSetResult, TodoUpdateParams, TodoUpdateResult,
    },
};

impl InMemoryRpcHost {
    pub(super) fn handle_model_list(&self, params: &ModelListParams) -> ModelListResult {
        let state = self.lock();
        let query_lower = params.query.as_deref().map(str::to_ascii_lowercase);
        let mut models: Vec<RpcModelInfo> = state
            .models
            .iter()
            .filter(|model| {
                params
                    .provider
                    .as_ref()
                    .is_none_or(|provider| &model.provider == provider)
            })
            .filter(|model| {
                query_lower.as_ref().is_none_or(|query| {
                    model.model_id.to_ascii_lowercase().contains(query)
                        || model.display_name.to_ascii_lowercase().contains(query)
                })
            })
            .cloned()
            .collect();
        if let Some(limit) = params.limit {
            models.truncate(limit);
        }
        ModelListResult { models }
    }

    pub(super) fn handle_model_set(
        &self,
        params: ModelSetParams,
    ) -> Result<ModelSetResult, RpcError> {
        if params.model_id.trim().is_empty() {
            return Err(RpcError::invalid_params("`model_id` must not be empty"));
        }
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let role = params.role.unwrap_or_default();
        let session = get_session_mut(&mut state, sid)?;
        if matches!(role, ModelRole::Default) {
            session.model.clone_from(&params.model_id);
            if params.provider.is_some() {
                session.provider.clone_from(&params.provider);
            }
        } else {
            session
                .role_models
                .insert(role.clone(), params.model_id.clone());
        }
        Ok(ModelSetResult {
            session_id: sid,
            provider: session.provider.clone(),
            model_id: params.model_id,
            role,
        })
    }

    pub(super) fn handle_effort_set(
        &self,
        params: &EffortSetParams,
    ) -> Result<EffortSetResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.effort = params.policy;
        let effective_effort = params
            .policy
            .persistent_effort()
            .or(Some(ThinkingEffort::High));
        Ok(EffortSetResult {
            session_id: sid,
            policy: params.policy,
            effective_effort,
        })
    }

    pub(super) fn handle_preset_list(&self, params: &PresetListParams) -> PresetListResult {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let active_preset = state
            .sessions
            .get(&sid)
            .and_then(|session| session.preset.clone());
        PresetListResult {
            presets: state.presets.values().cloned().collect(),
            active_preset,
        }
    }

    pub(super) fn handle_preset_set(
        &self,
        params: &PresetSetParams,
    ) -> Result<PresetSetResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let Some(preset) = state.presets.get(&params.preset).cloned() else {
            return Err(RpcError::not_found(format!(
                "model preset `{}` not found",
                params.preset
            )));
        };
        let session = get_session_mut(&mut state, sid)?;
        session.preset = Some(preset.name.clone());
        session.model.clone_from(&preset.model);
        session.effort = preset.effort;
        Ok(PresetSetResult {
            session_id: sid,
            preset,
        })
    }

    pub(super) fn handle_mode_set(
        &self,
        params: &ModeSetParams,
    ) -> Result<ModeSetResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.mode = params.mode;
        Ok(ModeSetResult {
            session_id: sid,
            mode: session.mode,
        })
    }

    pub(super) fn handle_config_get(&self, params: ConfigGetParams) -> ConfigGetResult {
        let state = self.lock();
        let entries = match params.key {
            Some(key) => {
                let mut map = BTreeMap::new();
                if let Some(value) = state.config.get(&key) {
                    map.insert(key, value.clone());
                }
                map
            }
            None => state.config.clone(),
        };
        ConfigGetResult { entries }
    }

    pub(super) fn handle_config_set(&self, params: ConfigSetParams) -> ConfigSetResult {
        let mut state = self.lock();
        state
            .config
            .insert(params.key.clone(), params.value.clone());
        ConfigSetResult {
            key: params.key,
            value: params.value,
        }
    }

    pub(super) fn handle_context_inspect(
        &self,
        params: &ContextInspectParams,
        ctx: &RpcContext,
    ) -> Result<ContextInspectResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        let active_host_tools = ctx.registered_host_tools().len();
        let active_uri_schemes = ctx.registered_uri_schemes().len();
        let estimated_tokens = session.estimated_tokens();
        let note_tokens = u64::try_from(
            session
                .notes
                .iter()
                .map(|note| note.body.len())
                .sum::<usize>()
                .div_ceil(4),
        )
        .unwrap_or(u64::MAX);
        Ok(ContextInspectResult {
            session_id: sid,
            estimated_tokens,
            context_window: 200_000,
            message_count: session.entries.len(),
            note_count: session.notes.len(),
            active_host_tools,
            active_uri_schemes,
            sections: vec![
                ContextSectionUsage {
                    section: "messages".to_owned(),
                    estimated_tokens: estimated_tokens.saturating_sub(note_tokens),
                    item_count: session.entries.len(),
                },
                ContextSectionUsage {
                    section: "notes".to_owned(),
                    estimated_tokens: note_tokens,
                    item_count: session.notes.len(),
                },
            ],
        })
    }

    pub(super) fn handle_notes_list(
        &self,
        params: &NotesListParams,
    ) -> Result<NotesListResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        Ok(NotesListResult {
            session_id: sid,
            notes: session.notes.clone(),
        })
    }

    pub(super) fn handle_notes_add(
        &self,
        params: NotesAddParams,
    ) -> Result<NotesAddResult, RpcError> {
        let note = SessionNote::new(params.id, params.body, self.now_unix_ms(), params.pinned)
            .map_err(|error| RpcError::invalid_params(error.to_string()))?;
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        if let Some(existing) = session.notes.iter_mut().find(|item| item.id == note.id) {
            *existing = note.clone();
        } else {
            if session.notes.len() >= MAX_SESSION_NOTES {
                return Err(RpcError::limit_exceeded(format!(
                    "session note limit ({MAX_SESSION_NOTES}) reached"
                )));
            }
            session.notes.push(note.clone());
        }
        Ok(NotesAddResult {
            session_id: sid,
            note,
        })
    }

    pub(super) fn handle_notes_remove(
        &self,
        params: NotesRemoveParams,
    ) -> Result<NotesRemoveResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let before = session.notes.len();
        session.notes.retain(|note| note.id != params.id);
        Ok(NotesRemoveResult {
            session_id: sid,
            id: params.id,
            removed: session.notes.len() < before,
        })
    }

    pub(super) fn handle_notes_clear(
        &self,
        params: &NotesClearParams,
    ) -> Result<NotesClearResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let before = session.notes.len();
        if params.include_pinned {
            session.notes.clear();
        } else {
            session.notes.retain(|note| note.pinned);
        }
        Ok(NotesClearResult {
            session_id: sid,
            cleared: before.saturating_sub(session.notes.len()),
        })
    }

    pub(super) fn handle_notes_pin(
        &self,
        params: &NotesPinParams,
    ) -> Result<NotesPinResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let Some(existing) = session.notes.iter_mut().find(|note| note.id == params.id) else {
            return Err(RpcError::not_found(format!(
                "session note `{}` not found",
                params.id
            )));
        };
        existing.pinned = params.pinned;
        let updated = existing.clone();
        Ok(NotesPinResult {
            session_id: sid,
            note: updated,
        })
    }

    pub(super) fn handle_todo_list(
        &self,
        params: &TodoListParams,
    ) -> Result<TodoListResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        Ok(TodoListResult {
            session_id: sid,
            items: session.todos.clone(),
        })
    }

    pub(super) fn handle_todo_set(&self, params: TodoSetParams) -> Result<TodoSetResult, RpcError> {
        if params.items.len() > MAX_TODO_ITEMS {
            return Err(RpcError::limit_exceeded(format!(
                "todo count exceeds maximum {MAX_TODO_ITEMS}"
            )));
        }
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.todos.clone_from(&params.items);
        Ok(TodoSetResult {
            session_id: sid,
            items: params.items,
        })
    }

    pub(super) fn handle_todo_update(
        &self,
        params: TodoUpdateParams,
    ) -> Result<TodoUpdateResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let Some(item) = session.todos.iter_mut().find(|todo| todo.id == params.id) else {
            return Err(RpcError::not_found(format!(
                "todo item `{}` not found",
                params.id
            )));
        };
        item.status = params.status;
        if let Some(title) = params.title {
            item.title = title;
        }
        let updated = item.clone();
        Ok(TodoUpdateResult {
            session_id: sid,
            item: updated,
        })
    }

    pub(super) fn handle_todo_clear(
        &self,
        params: &TodoClearParams,
    ) -> Result<TodoClearResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let cleared = session.todos.len();
        session.todos.clear();
        Ok(TodoClearResult {
            session_id: sid,
            cleared,
        })
    }

    pub(super) fn handle_subagent_list(&self, params: &SubagentListParams) -> SubagentListResult {
        let state = self.lock();
        let subagents = state
            .subagents
            .values()
            .filter(|subagent| {
                params
                    .session_id
                    .is_none_or(|sid| subagent.parent_session_id == sid)
            })
            .cloned()
            .collect();
        SubagentListResult {
            subagents,
            focused: state.focused_subagent.clone(),
        }
    }

    pub(super) fn handle_subagent_focus(
        &self,
        params: &SubagentFocusParams,
    ) -> Result<SubagentFocusResult, RpcError> {
        let mut state = self.lock();
        if let Some(target_id) = &params.subagent_id {
            if !state.subagents.contains_key(target_id) {
                return Err(RpcError::not_found(format!(
                    "subagent `{target_id}` not found"
                )));
            }
        }
        state.focused_subagent.clone_from(&params.subagent_id);
        Ok(SubagentFocusResult {
            focused: state.focused_subagent.clone(),
        })
    }

    pub(super) fn handle_subagent_cancel(
        &self,
        params: SubagentCancelParams,
    ) -> Result<SubagentCancelResult, RpcError> {
        let mut state = self.lock();
        let Some(subagent) = state.subagents.get_mut(&params.subagent_id) else {
            return Err(RpcError::not_found(format!(
                "subagent `{}` not found",
                params.subagent_id
            )));
        };
        let was_active = matches!(
            subagent.status,
            RpcSubagentStatus::Pending | RpcSubagentStatus::Running
        );
        if was_active {
            subagent.status = RpcSubagentStatus::Cancelled;
            subagent.updated_at_unix_ms = self.now_unix_ms();
        }
        Ok(SubagentCancelResult {
            subagent_id: params.subagent_id,
            cancelled: was_active,
        })
    }

    pub(super) fn handle_jobs_list(&self, params: &JobsListParams) -> JobsListResult {
        let state = self.lock();
        let jobs = state
            .jobs
            .values()
            .filter(|job| {
                params.include_finished
                    || matches!(job.status, RpcJobStatus::Queued | RpcJobStatus::Running)
            })
            .cloned()
            .collect();
        JobsListResult { jobs }
    }

    pub(super) fn handle_jobs_cancel(
        &self,
        params: JobsCancelParams,
    ) -> Result<JobsCancelResult, RpcError> {
        let mut state = self.lock();
        let Some(job) = state.jobs.get_mut(&params.job_id) else {
            return Err(RpcError::not_found(format!(
                "job `{}` not found",
                params.job_id
            )));
        };
        let was_active = matches!(job.status, RpcJobStatus::Queued | RpcJobStatus::Running);
        if was_active {
            job.status = RpcJobStatus::Cancelled;
        }
        Ok(JobsCancelResult {
            job_id: params.job_id,
            cancelled: was_active,
        })
    }

    pub(super) fn handle_auth_status(&self, params: AuthStatusParams) -> AuthStatusResult {
        let state = self.lock();
        let providers = match params.provider {
            Some(provider_id) => state
                .auth_providers
                .get(&provider_id)
                .cloned()
                .into_iter()
                .collect(),
            None => state.auth_providers.values().cloned().collect(),
        };
        AuthStatusResult { providers }
    }

    pub(super) fn handle_auth_login(
        &self,
        params: &AuthLoginParams,
    ) -> Result<AuthLoginResult, RpcError> {
        let mut state = self.lock();
        state.auth_rotation_counter = state
            .auth_rotation_counter
            .checked_add(1)
            .ok_or_else(|| RpcError::limit_exceeded("auth handle counter overflowed"))?;
        let seq = state.auth_rotation_counter;
        let handle = SecretHandleId::new(format!("sec-{}-{seq}", params.provider))
            .map_err(|error| RpcError::internal(error.to_string()))?;
        let expires_at = self.now_unix_ms().saturating_add(3_600_000);
        state.auth_providers.insert(
            params.provider.clone(),
            RpcAuthProviderStatus {
                provider: params.provider.clone(),
                authenticated: true,
                account_label: Some(format!("authenticated-{}", params.provider)),
                secret_handle: Some(handle.clone()),
                expires_at_unix_ms: Some(expires_at),
                can_rotate: true,
            },
        );
        Ok(AuthLoginResult {
            provider: params.provider.clone(),
            started: true,
            verification_uri: Some(format!(
                "https://auth.example.invalid/device/{}",
                params.provider
            )),
            user_code: Some("OMS-ABCD".to_owned()),
            secret_handle: Some(handle),
        })
    }

    pub(super) fn handle_auth_rotate(
        &self,
        params: AuthRotateParams,
    ) -> Result<AuthRotateResult, RpcError> {
        let mut state = self.lock();
        if !state.auth_providers.contains_key(&params.provider) {
            return Err(RpcError::not_found(format!(
                "provider `{}` not configured for auth rotation",
                params.provider
            )));
        }
        state.auth_rotation_counter = state
            .auth_rotation_counter
            .checked_add(1)
            .ok_or_else(|| RpcError::limit_exceeded("auth handle counter overflowed"))?;
        let seq = state.auth_rotation_counter;
        let new_handle = SecretHandleId::new(format!("sec-{}-{seq}", params.provider))
            .map_err(|error| RpcError::internal(error.to_string()))?;
        let expires_at = self.now_unix_ms().saturating_add(3_600_000);
        if let Some(status) = state.auth_providers.get_mut(&params.provider) {
            status.authenticated = true;
            status.secret_handle = Some(new_handle.clone());
            status.expires_at_unix_ms = Some(expires_at);
        }
        Ok(AuthRotateResult {
            provider: params.provider,
            rotated: true,
            secret_handle: Some(new_handle),
            expires_at_unix_ms: Some(expires_at),
        })
    }
}
