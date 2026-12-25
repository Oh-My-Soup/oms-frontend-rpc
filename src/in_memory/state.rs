//! Internal state representation for [`crate::InMemoryRpcHost`].

use std::collections::BTreeMap;

use oms_contracts::{
    BranchId, EffortPolicy, LeaseEpoch, ModelPreset, ModelPresetName, ModelRole, RunId,
    SecretHandleId, ServiceTier, SessionId, SessionNote, ThinkingEffort, TurnId,
};
use serde_json::Value;

use crate::{
    error::RpcError,
    ids::{JobId, ProviderId, SubagentId},
    protocol::{
        RpcAuthProviderStatus, RpcExecutionMode, RpcJobInfo, RpcModelInfo, RpcSubagentInfo,
        RpcTodoItem,
    },
};

#[derive(Debug, Clone)]
pub(super) struct StoredEntry {
    pub(super) entry_id: u64,
    pub(super) parent_entry_id: Option<u64>,
    pub(super) branch_id: BranchId,
    pub(super) role: String,
    pub(super) label: Option<String>,
    pub(super) text: String,
    pub(super) created_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct StoredSession {
    pub(super) session_id: SessionId,
    pub(super) branch_id: BranchId,
    pub(super) next_branch_id: BranchId,
    pub(super) lease_epoch: LeaseEpoch,
    pub(super) label: Option<String>,
    pub(super) pinned: bool,
    pub(super) provider: Option<ProviderId>,
    pub(super) model: String,
    pub(super) role_models: BTreeMap<ModelRole, String>,
    pub(super) effort: EffortPolicy,
    pub(super) preset: Option<ModelPresetName>,
    pub(super) mode: RpcExecutionMode,
    pub(super) is_streaming: bool,
    pub(super) last_prompt: Option<String>,
    pub(super) retry_attempts: u32,
    pub(super) steering_inbox: Vec<String>,
    pub(super) follow_ups: Vec<String>,
    pub(super) entries: Vec<StoredEntry>,
    pub(super) active_entry_id: Option<u64>,
    pub(super) next_entry_id: u64,
    pub(super) notes: Vec<SessionNote>,
    pub(super) todos: Vec<RpcTodoItem>,
    pub(super) updated_at_unix_ms: u64,
}

impl StoredSession {
    pub(super) fn new(
        session_id: SessionId,
        model: String,
        label: Option<String>,
        now_unix_ms: u64,
    ) -> Self {
        Self {
            session_id,
            branch_id: BranchId::initial(),
            next_branch_id: BranchId::new(2),
            lease_epoch: LeaseEpoch::initial(),
            label,
            pinned: false,
            provider: ProviderId::new("openai").ok(),
            model,
            role_models: BTreeMap::new(),
            effort: EffortPolicy::Auto,
            preset: None,
            mode: RpcExecutionMode::Default,
            is_streaming: false,
            last_prompt: None,
            retry_attempts: 0,
            steering_inbox: Vec::new(),
            follow_ups: Vec::new(),
            entries: Vec::new(),
            active_entry_id: None,
            next_entry_id: 1,
            notes: Vec::new(),
            todos: Vec::new(),
            updated_at_unix_ms: now_unix_ms,
        }
    }

    pub(super) fn append_entry(
        &mut self,
        role: &str,
        text: String,
        now_unix_ms: u64,
    ) -> Result<u64, RpcError> {
        let entry_id = self.next_entry_id;
        self.next_entry_id = self
            .next_entry_id
            .checked_add(1)
            .ok_or_else(|| RpcError::limit_exceeded("session entry ID counter overflowed"))?;
        self.entries.push(StoredEntry {
            entry_id,
            parent_entry_id: self.active_entry_id,
            branch_id: self.branch_id,
            role: role.to_owned(),
            label: None,
            text,
            created_at_unix_ms: now_unix_ms,
        });
        self.active_entry_id = Some(entry_id);
        self.updated_at_unix_ms = now_unix_ms;
        Ok(entry_id)
    }

    pub(super) fn estimated_tokens(&self) -> u64 {
        let entry_chars: usize = self.entries.iter().map(|entry| entry.text.len()).sum();
        let note_chars: usize = self.notes.iter().map(|note| note.body.len()).sum();
        let total = entry_chars.saturating_add(note_chars);
        u64::try_from(total.div_ceil(4)).unwrap_or(u64::MAX)
    }
}

pub(super) struct InMemoryState {
    pub(super) next_session_id: SessionId,
    pub(super) next_run_id: RunId,
    pub(super) next_turn_id: TurnId,
    pub(super) active_session: SessionId,
    pub(super) sessions: BTreeMap<SessionId, StoredSession>,
    pub(super) models: Vec<RpcModelInfo>,
    pub(super) presets: BTreeMap<ModelPresetName, ModelPreset>,
    pub(super) config: BTreeMap<String, Value>,
    pub(super) subagents: BTreeMap<SubagentId, RpcSubagentInfo>,
    pub(super) focused_subagent: Option<SubagentId>,
    pub(super) jobs: BTreeMap<JobId, RpcJobInfo>,
    pub(super) auth_providers: BTreeMap<ProviderId, RpcAuthProviderStatus>,
    pub(super) auth_rotation_counter: u64,
}

impl InMemoryState {
    pub(super) fn new(initial_unix_ms: u64) -> Self {
        let initial_id = SessionId::initial();
        let mut sessions = BTreeMap::new();
        sessions.insert(
            initial_id,
            StoredSession::new(
                initial_id,
                "gpt-5.4".to_owned(),
                Some("default".to_owned()),
                initial_unix_ms,
            ),
        );

        let mut models = Vec::new();
        if let Ok(openai) = ProviderId::new("openai") {
            models.push(RpcModelInfo {
                provider: openai,
                model_id: "gpt-5.4".to_owned(),
                display_name: "GPT-5.4".to_owned(),
                context_window: 200_000,
                supported_efforts: vec![
                    ThinkingEffort::Off,
                    ThinkingEffort::Low,
                    ThinkingEffort::Medium,
                    ThinkingEffort::High,
                    ThinkingEffort::Xhigh,
                ],
                default_service_tier: ServiceTier::Default,
            });
        }
        if let Ok(anthropic) = ProviderId::new("anthropic") {
            models.push(RpcModelInfo {
                provider: anthropic,
                model_id: "claude-sonnet-4-5".to_owned(),
                display_name: "Claude Sonnet 4.5".to_owned(),
                context_window: 200_000,
                supported_efforts: vec![
                    ThinkingEffort::Off,
                    ThinkingEffort::Low,
                    ThinkingEffort::Medium,
                    ThinkingEffort::High,
                    ThinkingEffort::Max,
                ],
                default_service_tier: ServiceTier::Default,
            });
        }

        let mut presets = BTreeMap::new();
        if let Ok(fast_name) = ModelPresetName::new("fast") {
            if let Ok(preset) = ModelPreset::new(fast_name.clone(), "gpt-5.4") {
                presets.insert(
                    fast_name,
                    preset
                        .with_effort(EffortPolicy::Persistent(ThinkingEffort::Low))
                        .with_service_tier(ServiceTier::Fast),
                );
            }
        }
        if let Ok(deep_name) = ModelPresetName::new("deep") {
            if let Ok(preset) = ModelPreset::new(deep_name.clone(), "claude-sonnet-4-5") {
                presets.insert(
                    deep_name,
                    preset.with_effort(EffortPolicy::Persistent(ThinkingEffort::High)),
                );
            }
        }

        let mut auth_providers = BTreeMap::new();
        if let Ok(openai) = ProviderId::new("openai") {
            auth_providers.insert(
                openai.clone(),
                RpcAuthProviderStatus {
                    provider: openai,
                    authenticated: true,
                    account_label: Some("default-openai".to_owned()),
                    secret_handle: SecretHandleId::new("sec-openai-1").ok(),
                    expires_at_unix_ms: Some(1_900_000_000_000),
                    can_rotate: true,
                },
            );
        }
        if let Ok(anthropic) = ProviderId::new("anthropic") {
            auth_providers.insert(
                anthropic.clone(),
                RpcAuthProviderStatus {
                    provider: anthropic,
                    authenticated: false,
                    account_label: None,
                    secret_handle: None,
                    expires_at_unix_ms: None,
                    can_rotate: true,
                },
            );
        }

        Self {
            next_session_id: SessionId::new(2),
            next_run_id: RunId::initial(),
            next_turn_id: TurnId::initial(),
            active_session: initial_id,
            sessions,
            models,
            presets,
            config: BTreeMap::new(),
            subagents: BTreeMap::new(),
            focused_subagent: None,
            jobs: BTreeMap::new(),
            auth_providers,
            auth_rotation_counter: 1,
        }
    }
}

pub(super) fn resolve_session_id(state: &InMemoryState, requested: Option<SessionId>) -> SessionId {
    requested.unwrap_or(state.active_session)
}

pub(super) fn get_session(
    state: &InMemoryState,
    session_id: SessionId,
) -> Result<&StoredSession, RpcError> {
    state.sessions.get(&session_id).ok_or_else(|| {
        RpcError::session_not_found(format!("session `{session_id}` does not exist"))
    })
}

pub(super) fn get_session_mut(
    state: &mut InMemoryState,
    session_id: SessionId,
) -> Result<&mut StoredSession, RpcError> {
    state.sessions.get_mut(&session_id).ok_or_else(|| {
        RpcError::session_not_found(format!("session `{session_id}` does not exist"))
    })
}
