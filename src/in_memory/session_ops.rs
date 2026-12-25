//! Session, tree, compaction, shake, and handoff operations for [`InMemoryRpcHost`].

use oms_contracts::{CompactionStrategy, LeaseEpoch};
use serde_json::{Value, json};

use super::{
    InMemoryRpcHost,
    state::{StoredSession, get_session, get_session_mut, resolve_session_id},
};
use crate::{
    error::RpcError,
    host::RpcContext,
    protocol::{
        CompactParams, CompactResult, HandoffParams, HandoffResult, RpcEventPayload,
        SessionBranchParams, SessionBranchResult, SessionDeleteParams, SessionDeleteResult,
        SessionExportFormat, SessionExportParams, SessionExportResult, SessionForkParams,
        SessionForkResult, SessionInfoParams, SessionInfoResult, SessionLabelParams,
        SessionLabelResult, SessionListParams, SessionListResult, SessionNewParams,
        SessionNewResult, SessionPinParams, SessionPinResult, SessionReadyEvent,
        SessionResumeParams, SessionResumeResult, SessionRewindParams, SessionRewindResult,
        SessionSummary, SessionTreeNode, SessionTreeParams, SessionTreeResult, ShakeParams,
        ShakeResult,
    },
};

impl InMemoryRpcHost {
    pub(super) fn handle_compact(&self, params: &CompactParams) -> Result<CompactResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let strategy = params.strategy.unwrap_or(CompactionStrategy::Soft);
        let tokens_before = session.estimated_tokens();
        let summary = format!(
            "compacted {} entries via {}",
            session.entries.len(),
            strategy.as_str()
        );
        if session.entries.len() > 2 {
            let keep_from = session.entries.len().saturating_sub(2);
            session.entries.drain(..keep_from);
        }
        let tokens_after = session.estimated_tokens();
        Ok(CompactResult {
            session_id: sid,
            strategy,
            summary: Some(summary),
            tokens_before,
            tokens_after,
        })
    }

    pub(super) fn handle_shake(&self, params: &ShakeParams) -> Result<ShakeResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let tokens_before = session.estimated_tokens();
        let before_count = session.entries.len();
        if session.entries.len() > 1 {
            session.entries.remove(0);
        }
        let removed_entries = before_count.saturating_sub(session.entries.len());
        let tokens_after = session.estimated_tokens();
        Ok(ShakeResult {
            session_id: sid,
            removed_entries,
            tokens_before,
            tokens_after,
        })
    }

    pub(super) fn handle_handoff(&self, params: &HandoffParams) -> Result<HandoffResult, RpcError> {
        let mut state = self.lock();
        let source_id = resolve_session_id(&state, params.session_id);
        let (model, entry_count) = {
            let source = get_session(&state, source_id)?;
            (source.model.clone(), source.entries.len())
        };
        let target_id = state.next_session_id;
        state.next_session_id = target_id
            .checked_next()
            .map_err(|_| RpcError::limit_exceeded("session ID counter overflowed"))?;
        let summary = format!(
            "handoff from {source_id} ({entry_count} entries; local_only={})",
            params.local_only
        );
        let now = self.now_unix_ms();
        let mut target = StoredSession::new(target_id, model, Some("handoff".to_owned()), now);
        target.append_entry("system", summary.clone(), now)?;
        state.sessions.insert(target_id, target);
        state.active_session = target_id;
        Ok(HandoffResult {
            source_session_id: source_id,
            target_session_id: target_id,
            summary,
        })
    }

    pub(super) fn handle_session_info(
        &self,
        params: &SessionInfoParams,
    ) -> Result<SessionInfoResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        Ok(SessionInfoResult {
            session_id: session.session_id,
            branch_id: session.branch_id,
            lease_epoch: session.lease_epoch,
            label: session.label.clone(),
            pinned: session.pinned,
            model: session.model.clone(),
            effort: session.effort,
            preset: session.preset.clone(),
            mode: session.mode,
            is_streaming: session.is_streaming,
            message_count: session.entries.len(),
            queued_follow_ups: session.follow_ups.len(),
        })
    }

    pub(super) fn handle_session_list(&self, params: &SessionListParams) -> SessionListResult {
        let state = self.lock();
        let mut sessions: Vec<SessionSummary> = state
            .sessions
            .values()
            .filter(|session| !params.pinned_only || session.pinned)
            .map(|session| SessionSummary {
                session_id: session.session_id,
                branch_id: session.branch_id,
                label: session.label.clone(),
                pinned: session.pinned,
                model: session.model.clone(),
                message_count: session.entries.len(),
                updated_at_unix_ms: session.updated_at_unix_ms,
            })
            .collect();
        if let Some(limit) = params.limit {
            sessions.truncate(limit);
        }
        SessionListResult { sessions }
    }

    pub(super) async fn handle_session_new(
        &self,
        params: SessionNewParams,
        ctx: RpcContext,
    ) -> Result<SessionNewResult, RpcError> {
        let result = {
            let mut state = self.lock();
            let sid = state.next_session_id;
            state.next_session_id = sid
                .checked_next()
                .map_err(|_| RpcError::limit_exceeded("session ID counter overflowed"))?;
            let model = params.model.unwrap_or_else(|| "gpt-5.4".to_owned());
            let session = StoredSession::new(sid, model, params.label, self.now_unix_ms());
            let branch_id = session.branch_id;
            let lease_epoch = session.lease_epoch;
            state.sessions.insert(sid, session);
            state.active_session = sid;
            SessionNewResult {
                session_id: sid,
                branch_id,
                lease_epoch,
            }
        };
        ctx.emit_event(
            Some(result.session_id),
            RpcEventPayload::SessionReady(SessionReadyEvent {
                session_id: result.session_id,
                branch_id: result.branch_id,
                lease_epoch: result.lease_epoch,
            }),
        )
        .await?;
        Ok(result)
    }

    pub(super) fn handle_session_resume(
        &self,
        params: &SessionResumeParams,
    ) -> Result<SessionResumeResult, RpcError> {
        let mut state = self.lock();
        let session = get_session_mut(&mut state, params.session_id)?;
        if let Some(branch_id) = params.branch_id {
            session.branch_id = branch_id;
        }
        session.lease_epoch = session
            .lease_epoch
            .checked_next()
            .map_err(|_| RpcError::limit_exceeded("lease epoch overflowed"))?;
        let branch_id = session.branch_id;
        let lease_epoch = session.lease_epoch;
        let message_count = session.entries.len();
        state.active_session = params.session_id;
        Ok(SessionResumeResult {
            session_id: params.session_id,
            branch_id,
            lease_epoch,
            message_count,
        })
    }

    pub(super) fn handle_session_branch(
        &self,
        params: SessionBranchParams,
    ) -> Result<SessionBranchResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        if let Some(entry_id) = params.from_entry_id {
            if !session
                .entries
                .iter()
                .any(|entry| entry.entry_id == entry_id)
            {
                return Err(RpcError::not_found(format!(
                    "entry `{entry_id}` not found in session `{sid}`"
                )));
            }
        }
        let parent_branch_id = session.branch_id;
        let new_branch_id = session.next_branch_id;
        let next_branch_id = new_branch_id
            .checked_next()
            .map_err(|_| RpcError::limit_exceeded("branch ID counter overflowed"))?;
        let next_lease_epoch = session
            .lease_epoch
            .checked_next()
            .map_err(|_| RpcError::limit_exceeded("lease epoch overflowed"))?;
        session.next_branch_id = next_branch_id;
        session.branch_id = new_branch_id;
        if let Some(entry_id) = params.from_entry_id {
            session.active_entry_id = Some(entry_id);
        }
        if let Some(label) = params.label {
            session.label = Some(label);
        }
        session.lease_epoch = next_lease_epoch;
        Ok(SessionBranchResult {
            session_id: sid,
            branch_id: new_branch_id,
            parent_branch_id,
            lease_epoch: session.lease_epoch,
        })
    }

    pub(super) fn handle_session_fork(
        &self,
        params: SessionForkParams,
    ) -> Result<SessionForkResult, RpcError> {
        let mut state = self.lock();
        let parent_sid = resolve_session_id(&state, params.session_id);
        let mut forked = get_session(&state, parent_sid)?.clone();
        let new_sid = state.next_session_id;
        state.next_session_id = new_sid
            .checked_next()
            .map_err(|_| RpcError::limit_exceeded("session ID counter overflowed"))?;
        forked.session_id = new_sid;
        forked.is_streaming = false;
        if let Some(branch) = params.from_branch_id {
            forked.branch_id = branch;
        }
        if let Some(label) = params.label {
            forked.label = Some(label);
        }
        forked.lease_epoch = LeaseEpoch::initial();
        let branch_id = forked.branch_id;
        let lease_epoch = forked.lease_epoch;
        state.sessions.insert(new_sid, forked);
        state.active_session = new_sid;
        Ok(SessionForkResult {
            session_id: new_sid,
            parent_session_id: parent_sid,
            branch_id,
            lease_epoch,
        })
    }

    pub(super) fn handle_session_tree(
        &self,
        params: &SessionTreeParams,
    ) -> Result<SessionTreeResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        let nodes = session
            .entries
            .iter()
            .map(|entry| SessionTreeNode {
                entry_id: entry.entry_id,
                parent_entry_id: entry.parent_entry_id,
                branch_id: entry.branch_id,
                role: entry.role.clone(),
                label: entry.label.clone(),
                preview: entry.text.chars().take(120).collect(),
                created_at_unix_ms: entry.created_at_unix_ms,
            })
            .collect();
        Ok(SessionTreeResult {
            session_id: sid,
            active_branch_id: session.branch_id,
            active_entry_id: session.active_entry_id,
            nodes,
        })
    }

    pub(super) fn handle_session_rewind(
        &self,
        params: &SessionRewindParams,
    ) -> Result<SessionRewindResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        let Some(pos) = session
            .entries
            .iter()
            .position(|entry| entry.entry_id == params.target_entry_id)
        else {
            return Err(RpcError::not_found(format!(
                "entry `{}` not found in session `{sid}`",
                params.target_entry_id
            )));
        };
        let keep_len = pos.saturating_add(1);
        let dropped_entries = session.entries.len().saturating_sub(keep_len);
        session.entries.truncate(keep_len);
        session.active_entry_id = Some(params.target_entry_id);
        Ok(SessionRewindResult {
            session_id: sid,
            branch_id: session.branch_id,
            active_entry_id: params.target_entry_id,
            dropped_entries,
        })
    }

    pub(super) fn handle_session_delete(
        &self,
        params: &SessionDeleteParams,
    ) -> SessionDeleteResult {
        let mut state = self.lock();
        let deleted = state.sessions.remove(&params.session_id).is_some();
        if state.active_session == params.session_id {
            if let Some(&next_active) = state.sessions.keys().next() {
                state.active_session = next_active;
            }
        }
        SessionDeleteResult {
            session_id: params.session_id,
            deleted,
        }
    }

    pub(super) fn handle_session_label(
        &self,
        params: SessionLabelParams,
    ) -> Result<SessionLabelResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        if let Some(entry_id) = params.entry_id {
            let Some(entry) = session
                .entries
                .iter_mut()
                .find(|entry| entry.entry_id == entry_id)
            else {
                return Err(RpcError::not_found(format!(
                    "entry `{entry_id}` not found in session `{sid}`"
                )));
            };
            entry.label.clone_from(&params.label);
        } else {
            session.label.clone_from(&params.label);
        }
        Ok(SessionLabelResult {
            session_id: sid,
            entry_id: params.entry_id,
            label: params.label,
        })
    }

    pub(super) fn handle_session_pin(
        &self,
        params: &SessionPinParams,
    ) -> Result<SessionPinResult, RpcError> {
        let mut state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session_mut(&mut state, sid)?;
        session.pinned = params.pinned;
        Ok(SessionPinResult {
            session_id: sid,
            pinned: session.pinned,
        })
    }

    pub(super) fn handle_session_export(
        &self,
        params: &SessionExportParams,
        ctx: &RpcContext,
    ) -> Result<SessionExportResult, RpcError> {
        let state = self.lock();
        let sid = resolve_session_id(&state, params.session_id);
        let session = get_session(&state, sid)?;
        let content = match params.format {
            SessionExportFormat::Json => {
                let items: Vec<Value> = session
                    .entries
                    .iter()
                    .map(|entry| {
                        json!({
                            "entry_id": entry.entry_id,
                            "role": ctx.redact_str(&entry.role),
                            "text": ctx.redact_str(&entry.text),
                        })
                    })
                    .collect();
                let mut exported = json!({
                    "session_id": sid,
                    "model": ctx.redact_str(&session.model),
                    "entries": items,
                });
                ctx.redact_json(&mut exported);
                let encoded = serde_json::to_string(&exported)
                    .map_err(|error| RpcError::internal(format!("export failed: {error}")))?;
                ctx.redact_str(&encoded)
            }
            SessionExportFormat::Markdown => {
                let mut out = format!("# Session {sid}\n\n");
                for entry in &session.entries {
                    out.push_str("## ");
                    out.push_str(&ctx.redact_str(&entry.role));
                    out.push('\n');
                    out.push_str(&ctx.redact_str(&entry.text));
                    out.push_str("\n\n");
                }
                ctx.redact_str(&out)
            }
            SessionExportFormat::Html => {
                let mut out = format!("<!doctype html><html><body><h1>Session {sid}</h1>");
                for entry in &session.entries {
                    let safe_role = escape_html(&ctx.redact_str(&entry.role));
                    let safe_text = escape_html(&ctx.redact_str(&entry.text));
                    out.push_str("<p><strong>");
                    out.push_str(&safe_role);
                    out.push_str(":</strong> ");
                    out.push_str(&safe_text);
                    out.push_str("</p>");
                }
                out.push_str("</body></html>");
                ctx.redact_str(&out)
            }
        };
        let byte_len = content.len();
        Ok(SessionExportResult {
            session_id: sid,
            format: params.format,
            content,
            byte_len,
        })
    }
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}
