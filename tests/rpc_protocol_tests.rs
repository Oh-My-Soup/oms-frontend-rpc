//! Comprehensive end-to-end duplex-stream and security tests for `oms-frontend-rpc`.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    BranchId, CapabilityEpoch, CapabilitySpec, CompactionMode, ContentDigest, EffectLifecycleState,
    EffortPolicy, EngineEvent, ExecutionContextScope, FsConstraints, HostUiRequest, LeaseEpoch,
    LogicalCallId, ModelPresetName, ModelRole, PolicyEpoch, ProviderFinishReason, ResourceHandleId,
    RunId, SecretHandleId, SessionId, SessionNoteId, SpeculationClass, ThinkingEffort, ToolOutcome,
    ToolOutput, ToolProgressUpdate, ToolResultBlock, TurnId,
};
use oms_frontend_rpc::{
    AuthLoginParams, AuthRotateParams, AuthStatusParams, CompactParams, ConfigGetParams,
    ConfigSetParams, ContextInspectParams, DialogPrompt, DialogRespondParams, EffortSetParams,
    ErrorEvent, EventFilterParams, FollowUpParams, HandoffParams, HostToolContent,
    HostToolDefinition, HostToolInvokeParams, HostToolInvokeResult, HostToolName,
    HostToolRegisterParams, HostToolUnregisterParams, HostUriReadParams, HostUriReadResult,
    HostUriRegisterParams, HostUriScheme, HostUriSchemeDefinition, HostUriWriteParams,
    HostUriWriteResult, InMemoryRpcHost, JobId, JobsCancelParams, JobsListParams,
    METHOD_HOST_TOOL_INVOKE, METHOD_URI_READ, METHOD_URI_WRITE, MIN_ALLOWED_RPC_LINE_BYTES,
    ModeSetParams, ModelListParams, ModelSetParams, NotesAddParams, NotesClearParams,
    NotesListParams, NotesPinParams, NotesRemoveParams, PermissionRespondParams, PresetListParams,
    PresetSetParams, PromptParams, PromptResult, ProviderId, RPC_PROTOCOL_VERSION,
    RPC_REDACTION_SENTINEL, RetryParams, RpcApprovalId, RpcAuthLoginMode, RpcContext, RpcDialogId,
    RpcDialogKind, RpcDialogResponse, RpcError, RpcErrorBody, RpcErrorCode, RpcEvent,
    RpcEventPayload, RpcExecutionMode, RpcFrame, RpcHelloParams, RpcJobInfo, RpcJobStatus,
    RpcPermissionOutcome, RpcPermissionPolicy, RpcRequest, RpcRequestId, RpcResponse,
    RpcRuntimeHost, RpcSecretRedactor, RpcServer, RpcServerCapabilities, RpcServerConfig,
    RpcSubagentInfo, RpcSubagentStatus, RpcTodoItem, RpcTodoStatus, SUPPORTED_INBOUND_METHODS,
    SessionBranchParams, SessionDeleteParams, SessionExportFormat, SessionExportParams,
    SessionForkParams, SessionInfoParams, SessionLabelParams, SessionListParams, SessionNewParams,
    SessionPinParams, SessionResumeParams, SessionRewindParams, SessionTreeParams, ShakeParams,
    SteerParams, StreamingBehavior, SubagentCancelParams, SubagentEvent, SubagentEventKind,
    SubagentFocusParams, SubagentId, SubagentListParams, TextDeltaEvent, TodoClearParams,
    TodoItemId, TodoListParams, TodoSetParams, TodoUpdateParams, ToolEndEvent, ToolProgressEvent,
    ToolStartEvent, TurnEndEvent, TurnStartEvent, map_engine_event_to_rpc,
};
use serde::Serialize;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
    sync::Notify,
    task::JoinHandle,
};

struct RpcTestClient {
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    writer: tokio::io::WriteHalf<DuplexStream>,
    next_id: u64,
}

impl RpcTestClient {
    fn spawn_server<H: RpcRuntimeHost + 'static>(
        host: Arc<H>,
        config: RpcServerConfig,
    ) -> (Self, JoinHandle<Result<(), RpcError>>) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (client_read, client_write) = tokio::io::split(client_io);

        let server = RpcServer::with_config(host, config);
        let handle = tokio::spawn(async move {
            server
                .serve(BufReader::new(server_read), server_write)
                .await
        });

        let client = Self {
            reader: BufReader::new(client_read),
            writer: client_write,
            next_id: 1,
        };
        (client, handle)
    }

    fn alloc_id(&mut self) -> RpcRequestId {
        let num = self.next_id;
        self.next_id += 1;
        RpcRequestId::new(format!("cli-{num}")).unwrap()
    }

    async fn send_raw_bytes(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn send_frame(&mut self, frame: &RpcFrame) {
        let mut line = serde_json::to_string(frame).unwrap();
        line.push('\n');
        self.send_raw_bytes(line.as_bytes()).await;
    }

    async fn send_request<P: Serialize>(&mut self, method: &str, params: &P) -> RpcRequestId {
        let id = self.alloc_id();
        let request = RpcRequest::with_typed_params(id.clone(), method, params).unwrap();
        self.send_frame(&RpcFrame::Request(request)).await;
        id
    }

    async fn read_raw_line(&mut self) -> Option<String> {
        let mut line = String::new();
        let bytes = tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("timed out reading RPC frame from server")
            .unwrap();
        if bytes == 0 { None } else { Some(line) }
    }

    async fn read_frame(&mut self) -> Option<RpcFrame> {
        let line = self.read_raw_line().await?;
        let frame: RpcFrame = serde_json::from_str(line.trim())
            .unwrap_or_else(|error| panic!("failed to parse outbound RPC frame `{line}`: {error}"));
        Some(frame)
    }

    async fn call<P: Serialize>(
        &mut self,
        method: &str,
        params: &P,
    ) -> (RpcResponse, Vec<RpcEvent>) {
        let id = self.send_request(method, params).await;
        self.wait_for_response(&id).await
    }

    async fn wait_for_response(&mut self, id: &RpcRequestId) -> (RpcResponse, Vec<RpcEvent>) {
        let mut events = Vec::new();
        loop {
            let frame = self
                .read_frame()
                .await
                .expect("server closed stream before answering request");
            match frame {
                RpcFrame::Response(resp) if resp.id.as_ref() == Some(id) => {
                    return (resp, events);
                }
                RpcFrame::Event(event) => events.push(event),
                other => panic!("unexpected frame while waiting for `{id}`: {other:?}"),
            }
        }
    }

    async fn close_input(self) -> Vec<RpcFrame> {
        let Self {
            mut reader,
            mut writer,
            ..
        } = self;
        writer.shutdown().await.unwrap();
        drop(writer);
        let mut trailing = Vec::new();
        loop {
            let mut line = String::new();
            let bytes = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
                .await
                .expect("timed out draining trailing RPC frames")
                .unwrap();
            if bytes == 0 {
                break;
            }
            let frame: RpcFrame = serde_json::from_str(line.trim()).unwrap();
            trailing.push(frame);
        }
        trailing
    }
}

fn sample_approval_request(
    approval_id: &str,
    severity: ApprovalSeverity,
    capabilities: Vec<CapabilitySpec>,
) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: approval_id.to_owned(),
        severity,
        summary: format!("approve {approval_id}"),
        requested_capabilities: capabilities,
        binding: AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"test-module"),
            tool_id: "fs.write".to_owned(),
            finalized_op_digest: ContentDigest::sha256_of(b"test-op"),
            resolved_resource_ids: vec![ResourceHandleId::new("workspace-root").unwrap()],
            logical_call_id: LogicalCallId::initial(),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        },
        speculation_class: SpeculationClass::None,
    }
}

#[tokio::test]
async fn hello_ping_and_protocol_version_negotiation_reject_unsupported_versions() {
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    assert!(
        SUPPORTED_INBOUND_METHODS.len() >= 50,
        "expected full ~50+ command surface, got {}",
        SUPPORTED_INBOUND_METHODS.len()
    );

    let (hello, _) = client
        .call(
            "rpc.hello",
            &RpcHelloParams {
                protocol_version: Some(RPC_PROTOCOL_VERSION),
                client_name: Some("test-embedder".to_owned()),
                client_version: Some("1.0.0".to_owned()),
            },
        )
        .await;
    assert!(hello.ok);
    let hello_res = hello.result.unwrap();
    assert_eq!(hello_res["protocol_version"], RPC_PROTOCOL_VERSION);
    assert_eq!(hello_res["server_name"], "oms-frontend-rpc");
    assert_eq!(hello_res["capabilities"]["trusted_permissions"], true);

    let (bad_ver, _) = client
        .call(
            "rpc.hello",
            &RpcHelloParams {
                protocol_version: Some(99),
                client_name: None,
                client_version: None,
            },
        )
        .await;
    assert!(!bad_ver.ok);
    assert_eq!(bad_ver.error.unwrap().code, RpcErrorCode::InvalidRequest);

    let (pong, _) = client.call("rpc.ping", &json!({})).await;
    assert!(pong.ok);
    assert_eq!(pong.result.unwrap()["ok"], true);

    let (unknown, _) = client.call("does.not.exist", &json!({})).await;
    assert!(!unknown.ok);
    assert_eq!(unknown.error.unwrap().code, RpcErrorCode::MethodNotFound);

    for reverse_method in [METHOD_HOST_TOOL_INVOKE, METHOD_URI_READ, METHOD_URI_WRITE] {
        let (rejected, _) = client.call(reverse_method, &json!({})).await;
        assert!(!rejected.ok);
        assert_eq!(rejected.error.unwrap().code, RpcErrorCode::InvalidRequest);
    }

    // Malformed JSON and inbound event frames produce structured errors without dropping stream.
    client.send_raw_bytes(b"{not-valid-json\n").await;
    let parse_err = match client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => resp,
        other => panic!("expected error response, got {other:?}"),
    };
    assert!(!parse_err.ok);
    assert_eq!(parse_err.error.unwrap().code, RpcErrorCode::ParseError);

    client
        .send_frame(&RpcFrame::Event(RpcEvent::new(
            1,
            None,
            RpcEventPayload::Error(ErrorEvent {
                code: RpcErrorCode::InternalError,
                message: "client-sent event".to_owned(),
                run_id: None,
                turn_id: None,
            }),
        )))
        .await;
    let evt_err = match client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => resp,
        other => panic!("expected invalid_request response, got {other:?}"),
    };
    assert!(!evt_err.ok);
    assert_eq!(evt_err.error.unwrap().code, RpcErrorCode::InvalidRequest);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn turn_control_commands_execute_full_lifecycle_and_stream_ordered_events() {
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

    let (empty_prompt, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "   ".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(!empty_prompt.ok);
    assert_eq!(
        empty_prompt.error.unwrap().code,
        RpcErrorCode::InvalidParams
    );

    let (prompt_resp, prompt_events) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "hello rpc".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(prompt_resp.ok);
    let event_names: Vec<&str> = prompt_events.iter().map(RpcEvent::event_name).collect();
    assert_eq!(
        event_names,
        vec!["turn.start", "thinking.delta", "text.delta", "turn.end"]
    );
    assert!(
        prompt_events
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq)
    );

    let (steer_resp, _) = client
        .call(
            "steer",
            &SteerParams {
                session_id: Some(SessionId::initial()),
                run_id: None,
                text: "focus on tests".to_owned(),
            },
        )
        .await;
    assert!(steer_resp.ok);
    assert_eq!(
        host.steering_messages(SessionId::initial()),
        vec!["focus on tests".to_owned()]
    );

    let (follow_resp, _) = client
        .call(
            "follow_up",
            &FollowUpParams {
                session_id: Some(SessionId::initial()),
                text: "then summarize".to_owned(),
            },
        )
        .await;
    assert!(follow_resp.ok);
    assert_eq!(follow_resp.result.unwrap()["queue_len"], 1);

    let (abort_resp, _) = client.call("abort", &json!({})).await;
    assert!(abort_resp.ok);

    let (retry_resp, retry_events) = client
        .call(
            "retry",
            &RetryParams {
                session_id: Some(SessionId::initial()),
                reason: Some("transient".to_owned()),
            },
        )
        .await;
    assert!(retry_resp.ok);
    assert_eq!(retry_resp.result.unwrap()["attempt"], 1);
    assert!(
        retry_events
            .iter()
            .any(|event| event.event_name() == "turn.end")
    );

    let (compact_resp, _) = client
        .call(
            "compact",
            &CompactParams {
                session_id: Some(SessionId::initial()),
                strategy: Some(CompactionMode::Soft),
                custom_instructions: Some("preserve decisions".to_owned()),
            },
        )
        .await;
    assert!(compact_resp.ok);
    assert_eq!(compact_resp.result.unwrap()["strategy"], "soft");

    let (remote_compact_resp, _) = client
        .call(
            "compact",
            &CompactParams {
                session_id: Some(SessionId::initial()),
                strategy: Some(CompactionMode::Remote),
                custom_instructions: None,
            },
        )
        .await;
    assert!(remote_compact_resp.ok);
    assert_eq!(remote_compact_resp.result.unwrap()["strategy"], "remote");

    let (shake_resp, _) = client
        .call(
            "shake",
            &ShakeParams {
                session_id: Some(SessionId::initial()),
                target_tokens: Some(100),
            },
        )
        .await;
    assert!(shake_resp.ok);

    let (handoff_resp, _) = client
        .call(
            "handoff",
            &HandoffParams {
                session_id: Some(SessionId::initial()),
                custom_instructions: None,
                local_only: true,
            },
        )
        .await;
    assert!(handoff_resp.ok);
    assert_ne!(
        handoff_resp.result.as_ref().unwrap()["source_session_id"],
        handoff_resp.result.as_ref().unwrap()["target_session_id"]
    );

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn session_and_tree_commands_manage_branches_forks_rewinds_labels_pins_and_exports() {
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let (created, ready_events) = client
        .call(
            "session.new",
            &SessionNewParams {
                parent_session_id: None,
                model: Some("gpt-5.4".to_owned()),
                label: Some("sprint-alpha".to_owned()),
            },
        )
        .await;
    assert!(created.ok);
    let sid: SessionId =
        serde_json::from_value(created.result.unwrap()["session_id"].clone()).unwrap();
    assert!(
        ready_events
            .iter()
            .any(|event| event.event_name() == "session.ready")
    );

    // Seed two turns so the tree has 4 entries.
    let (turn_a, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(sid),
                text: "first step".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(turn_a.ok);
    let (turn_b, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(sid),
                text: "second step".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(turn_b.ok);

    let (info, _) = client
        .call(
            "session.info",
            &SessionInfoParams {
                session_id: Some(sid),
            },
        )
        .await;
    assert!(info.ok);
    assert_eq!(info.result.unwrap()["message_count"], 4);

    let (tree, _) = client
        .call(
            "session.tree",
            &SessionTreeParams {
                session_id: Some(sid),
            },
        )
        .await;
    assert!(tree.ok);
    assert_eq!(tree.result.unwrap()["nodes"].as_array().unwrap().len(), 4);

    let (labeled_entry, _) = client
        .call(
            "session.label",
            &SessionLabelParams {
                session_id: Some(sid),
                entry_id: Some(2),
                label: Some("checkpoint-a".to_owned()),
            },
        )
        .await;
    assert!(labeled_entry.ok);

    let (rewound, _) = client
        .call(
            "session.rewind",
            &SessionRewindParams {
                session_id: Some(sid),
                target_entry_id: 2,
                summarize: false,
            },
        )
        .await;
    assert!(rewound.ok);
    assert_eq!(rewound.result.unwrap()["dropped_entries"], 2);

    let (branched, _) = client
        .call(
            "session.branch",
            &SessionBranchParams {
                session_id: Some(sid),
                from_entry_id: Some(2),
                label: Some("experiment".to_owned()),
            },
        )
        .await;
    assert!(branched.ok);
    let branch_id: BranchId =
        serde_json::from_value(branched.result.unwrap()["branch_id"].clone()).unwrap();

    let (pinned, _) = client
        .call(
            "session.pin",
            &SessionPinParams {
                session_id: Some(sid),
                pinned: true,
            },
        )
        .await;
    assert!(pinned.ok);
    assert_eq!(pinned.result.unwrap()["pinned"], true);

    let (listed, _) = client
        .call(
            "session.list",
            &SessionListParams {
                limit: Some(10),
                pinned_only: true,
            },
        )
        .await;
    assert!(listed.ok);
    assert_eq!(
        listed.result.unwrap()["sessions"].as_array().unwrap().len(),
        1
    );

    let (forked, _) = client
        .call(
            "session.fork",
            &SessionForkParams {
                session_id: Some(sid),
                from_branch_id: Some(branch_id),
                label: Some("forked-copy".to_owned()),
            },
        )
        .await;
    assert!(forked.ok);
    let forked_sid: SessionId =
        serde_json::from_value(forked.result.unwrap()["session_id"].clone()).unwrap();

    let (resumed, _) = client
        .call(
            "session.resume",
            &SessionResumeParams {
                session_id: sid,
                branch_id: Some(branch_id),
            },
        )
        .await;
    assert!(resumed.ok);

    for format in [
        SessionExportFormat::Json,
        SessionExportFormat::Markdown,
        SessionExportFormat::Html,
    ] {
        let (exported, _) = client
            .call(
                "session.export",
                &SessionExportParams {
                    session_id: Some(sid),
                    format,
                },
            )
            .await;
        assert!(exported.ok);
        assert_ne!(exported.result.unwrap()["content"].as_str().unwrap(), "");
    }

    let (deleted, _) = client
        .call(
            "session.delete",
            &SessionDeleteParams {
                session_id: forked_sid,
            },
        )
        .await;
    assert!(deleted.ok);
    assert_eq!(deleted.result.unwrap()["deleted"], true);

    let (missing, _) = client
        .call(
            "session.info",
            &SessionInfoParams {
                session_id: Some(forked_sid),
            },
        )
        .await;
    assert!(!missing.ok);
    assert_eq!(missing.error.unwrap().code, RpcErrorCode::SessionNotFound);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn model_config_context_notes_and_todo_commands_roundtrip_all_state() {
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let (models, _) = client
        .call(
            "model.list",
            &ModelListParams {
                provider: Some(ProviderId::new("anthropic").unwrap()),
                query: Some("sonnet".to_owned()),
                limit: Some(5),
            },
        )
        .await;
    assert!(models.ok);
    assert_eq!(
        models.result.unwrap()["models"].as_array().unwrap().len(),
        1
    );

    let (model_set, _) = client
        .call(
            "model.set",
            &ModelSetParams {
                session_id: None,
                provider: Some(ProviderId::new("anthropic").unwrap()),
                model_id: "claude-sonnet-4-5".to_owned(),
                role: Some(ModelRole::Default),
            },
        )
        .await;
    assert!(model_set.ok);

    let (effort_set, _) = client
        .call(
            "effort.set",
            &EffortSetParams {
                session_id: None,
                policy: EffortPolicy::Persistent(ThinkingEffort::Xhigh),
            },
        )
        .await;
    assert!(effort_set.ok);
    assert_eq!(effort_set.result.unwrap()["effective_effort"], "xhigh");

    let (preset_list, _) = client
        .call("preset.list", &PresetListParams::default())
        .await;
    assert!(preset_list.ok);
    assert!(
        preset_list.result.unwrap()["presets"]
            .as_array()
            .unwrap()
            .len()
            >= 2
    );

    let (preset_set, _) = client
        .call(
            "preset.set",
            &PresetSetParams {
                session_id: None,
                preset: ModelPresetName::new("fast").unwrap(),
            },
        )
        .await;
    assert!(preset_set.ok);
    assert_eq!(preset_set.result.unwrap()["preset"]["name"], "fast");

    let (mode_set, _) = client
        .call(
            "mode.set",
            &ModeSetParams {
                session_id: None,
                mode: RpcExecutionMode::Plan,
            },
        )
        .await;
    assert!(mode_set.ok);
    assert_eq!(mode_set.result.unwrap()["mode"], "plan");

    let (bad_cfg, _) = client
        .call(
            "config.set",
            &ConfigSetParams {
                key: "bad key with spaces".to_owned(),
                value: json!(true),
            },
        )
        .await;
    assert!(!bad_cfg.ok);
    assert_eq!(bad_cfg.error.unwrap().code, RpcErrorCode::InvalidParams);

    let (cfg_set, _) = client
        .call(
            "config.set",
            &ConfigSetParams {
                key: "ui.compact_diff".to_owned(),
                value: json!(true),
            },
        )
        .await;
    assert!(cfg_set.ok);

    let (cfg_get, _) = client
        .call(
            "config.get",
            &ConfigGetParams {
                key: Some("ui.compact_diff".to_owned()),
            },
        )
        .await;
    assert!(cfg_get.ok);
    assert_eq!(cfg_get.result.unwrap()["entries"]["ui.compact_diff"], true);

    // Session notes lifecycle
    let note_a = SessionNoteId::new("release-check").unwrap();
    let note_b = SessionNoteId::new("scratch-note").unwrap();
    let (added_a, _) = client
        .call(
            "notes.add",
            &NotesAddParams {
                session_id: None,
                id: note_a.clone(),
                body: "verify migration scripts".to_owned(),
                pinned: false,
            },
        )
        .await;
    assert!(added_a.ok);
    let (added_b, _) = client
        .call(
            "notes.add",
            &NotesAddParams {
                session_id: None,
                id: note_b.clone(),
                body: "temporary scratch".to_owned(),
                pinned: false,
            },
        )
        .await;
    assert!(added_b.ok);

    let (pinned_a, _) = client
        .call(
            "notes.pin",
            &NotesPinParams {
                session_id: None,
                id: note_a.clone(),
                pinned: true,
            },
        )
        .await;
    assert!(pinned_a.ok);

    let (cleared_unpinned, _) = client
        .call(
            "notes.clear",
            &NotesClearParams {
                session_id: None,
                include_pinned: false,
            },
        )
        .await;
    assert!(cleared_unpinned.ok);
    assert_eq!(cleared_unpinned.result.unwrap()["cleared"], 1);

    let (notes_after, _) = client.call("notes.list", &NotesListParams::default()).await;
    assert!(notes_after.ok);
    assert_eq!(
        notes_after.result.unwrap()["notes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (removed_a, _) = client
        .call(
            "notes.remove",
            &NotesRemoveParams {
                session_id: None,
                id: note_a,
            },
        )
        .await;
    assert!(removed_a.ok);
    assert_eq!(removed_a.result.unwrap()["removed"], true);

    // Todo lifecycle
    let todo_id = TodoItemId::new("task-write-docs").unwrap();
    let (todo_set, _) = client
        .call(
            "todo.set",
            &TodoSetParams {
                session_id: None,
                items: vec![RpcTodoItem {
                    id: todo_id.clone(),
                    title: "Write RPC docs".to_owned(),
                    status: RpcTodoStatus::Pending,
                    details: None,
                }],
            },
        )
        .await;
    assert!(todo_set.ok);

    let (todo_updated, _) = client
        .call(
            "todo.update",
            &TodoUpdateParams {
                session_id: None,
                id: todo_id,
                status: RpcTodoStatus::Completed,
                title: Some("Write RPC docs (done)".to_owned()),
            },
        )
        .await;
    assert!(todo_updated.ok);
    assert_eq!(todo_updated.result.unwrap()["item"]["status"], "completed");

    let (todo_list, _) = client.call("todo.list", &TodoListParams::default()).await;
    assert!(todo_list.ok);
    assert_eq!(
        todo_list.result.unwrap()["items"].as_array().unwrap().len(),
        1
    );

    let (todo_cleared, _) = client.call("todo.clear", &TodoClearParams::default()).await;
    assert!(todo_cleared.ok);
    assert_eq!(todo_cleared.result.unwrap()["cleared"], 1);

    let (ctx_info, _) = client
        .call("context.inspect", &ContextInspectParams::default())
        .await;
    assert!(ctx_info.ok);
    assert_eq!(ctx_info.result.unwrap()["context_window"], 200_000);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn subagent_jobs_and_brokered_auth_commands_never_expose_raw_credentials() {
    let host = Arc::new(InMemoryRpcHost::new());
    let sub_id = SubagentId::new("sub-research").unwrap();
    let job_id = JobId::new("job-build").unwrap();
    host.insert_subagent(RpcSubagentInfo {
        subagent_id: sub_id.clone(),
        parent_session_id: SessionId::initial(),
        role: "researcher".to_owned(),
        status: RpcSubagentStatus::Running,
        summary: Some("scanning crate".to_owned()),
        updated_at_unix_ms: 100,
    });
    host.insert_job(RpcJobInfo {
        job_id: job_id.clone(),
        kind: "cargo_test".to_owned(),
        status: RpcJobStatus::Running,
        summary: Some("running suite".to_owned()),
        started_at_unix_ms: 100,
    });

    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let (sub_list, _) = client
        .call("subagent.list", &SubagentListParams::default())
        .await;
    assert!(sub_list.ok);
    assert_eq!(
        sub_list.result.unwrap()["subagents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (sub_focus, _) = client
        .call(
            "subagent.focus",
            &SubagentFocusParams {
                subagent_id: Some(sub_id.clone()),
            },
        )
        .await;
    assert!(sub_focus.ok);
    assert_eq!(sub_focus.result.unwrap()["focused"], "sub-research");

    let (sub_cancel, _) = client
        .call(
            "subagent.cancel",
            &SubagentCancelParams {
                subagent_id: sub_id,
                reason: Some("no longer needed".to_owned()),
            },
        )
        .await;
    assert!(sub_cancel.ok);
    assert_eq!(sub_cancel.result.unwrap()["cancelled"], true);

    let (jobs_list, _) = client.call("jobs.list", &JobsListParams::default()).await;
    assert!(jobs_list.ok);
    assert_eq!(
        jobs_list.result.unwrap()["jobs"].as_array().unwrap().len(),
        1
    );

    let (job_cancel, _) = client
        .call(
            "jobs.cancel",
            &JobsCancelParams {
                job_id,
                reason: Some("operator stop".to_owned()),
            },
        )
        .await;
    assert!(job_cancel.ok);
    assert_eq!(job_cancel.result.unwrap()["cancelled"], true);

    let (auth_status, _) = client
        .call("auth.status", &AuthStatusParams::default())
        .await;
    assert!(auth_status.ok);
    let providers = auth_status.result.unwrap()["providers"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        providers
            .iter()
            .any(|entry| entry["secret_handle"] == "sec-openai-1")
    );

    let (login_resp, _) = client
        .call(
            "auth.login",
            &AuthLoginParams {
                provider: ProviderId::new("anthropic").unwrap(),
                mode: RpcAuthLoginMode::DeviceCode,
            },
        )
        .await;
    assert!(login_resp.ok);
    let login_json = login_resp.result.unwrap();
    assert_eq!(login_json["started"], true);
    let initial_handle = login_json["secret_handle"].as_str().unwrap().to_owned();
    assert!(initial_handle.starts_with("sec-anthropic-"));

    let (rotate_resp, _) = client
        .call(
            "auth.rotate",
            &AuthRotateParams {
                provider: ProviderId::new("anthropic").unwrap(),
                secret_handle: Some(SecretHandleId::new(&initial_handle).unwrap()),
            },
        )
        .await;
    assert!(rotate_resp.ok);
    let rotated_handle = rotate_resp.result.unwrap()["secret_handle"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rotated_handle, initial_handle);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn oversized_inbound_frame_is_rejected_without_breaking_subsequent_commands() {
    let host = Arc::new(InMemoryRpcHost::new());
    let config = RpcServerConfig::default()
        .with_max_line_bytes(MIN_ALLOWED_RPC_LINE_BYTES)
        .unwrap();
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    let huge = format!(
        "{{\"type\":\"request\",\"id\":\"big\",\"method\":\"prompt\",\"params\":{{\"text\":\"{}\"}}}}\n",
        "x".repeat(2048)
    );
    client.send_raw_bytes(huge.as_bytes()).await;

    let frame = client.read_frame().await.unwrap();
    match frame {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::FrameTooLarge);
        }
        other => panic!("expected frame_too_large response, got {other:?}"),
    }

    // Invalid UTF-8 line is also rejected cleanly without dropping the connection.
    client.send_raw_bytes(b"\xff\xfe\xfd\n").await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::ParseError);
        }
        other => panic!("expected parse_error response, got {other:?}"),
    }

    // Stream remains completely healthy for subsequent requests.
    let (pong, _) = client.call("rpc.ping", &json!({})).await;
    assert!(pong.ok);
    assert_eq!(pong.result.unwrap()["ok"], true);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct HostToolCallbackRuntime;

#[async_trait]
impl RpcRuntimeHost for HostToolCallbackRuntime {
    fn capabilities(&self) -> RpcServerCapabilities {
        RpcServerCapabilities {
            host_tools: true,
            ..RpcServerCapabilities::default()
        }
    }

    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        let run_id = RunId::initial();
        let turn_id = TurnId::initial();
        let call_id = LogicalCallId::initial();

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnStart(TurnStartEvent { run_id, turn_id }),
        )
        .await?;

        // Unregistered tool must fail closed without touching the wire.
        let unregistered = ctx
            .invoke_host_tool(HostToolInvokeParams {
                tool_call_id: call_id,
                name: HostToolName::new("unregistered_tool").unwrap(),
                arguments: json!({}),
            })
            .await;
        assert_eq!(unregistered.unwrap_err().code(), RpcErrorCode::NotFound);

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::ToolStart(ToolStartEvent {
                turn_id,
                logical_call_id: call_id,
                tool_name: "lookup_ticket".to_owned(),
                state: EffectLifecycleState::Dispatched,
            }),
        )
        .await?;

        let result = ctx
            .invoke_host_tool(HostToolInvokeParams {
                tool_call_id: call_id,
                name: HostToolName::new("lookup_ticket").unwrap(),
                arguments: json!({ "ticket": "OMS-42" }),
            })
            .await?;

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::ToolProgress(ToolProgressEvent {
                turn_id: Some(turn_id),
                logical_call_id: call_id,
                message: "host tool replied".to_owned(),
                bytes_processed: Some(18),
                total_bytes: Some(18),
            }),
        )
        .await?;

        let summary_text = match result.content.first() {
            Some(HostToolContent::Text { text }) => text.clone(),
            _ => "empty".to_owned(),
        };

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::ToolEnd(ToolEndEvent {
                turn_id,
                logical_call_id: call_id,
                tool_name: "lookup_ticket".to_owned(),
                outcome: ToolOutcome::Completed {
                    output: ToolOutput::text(&summary_text),
                },
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: format!("result={summary_text}"),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id,
                turn_id,
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;

        Ok(PromptResult {
            session_id: sid,
            run_id,
            turn_id,
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn host_owned_tool_registration_and_reverse_invoke_callback_roundtrip_during_prompt() {
    let host = Arc::new(HostToolCallbackRuntime);
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let tool_name = HostToolName::new("lookup_ticket").unwrap();
    let (reg, _) = client
        .call(
            "host_tool.register",
            &HostToolRegisterParams {
                tools: vec![HostToolDefinition {
                    name: tool_name.clone(),
                    description: "Look up an issue ticket in the embedding host".to_owned(),
                    parameters: json!({
                        "type": "object",
                        "properties": { "ticket": { "type": "string" } },
                        "required": ["ticket"]
                    }),
                    label: Some("Lookup Ticket".to_owned()),
                    read_only: true,
                }],
                replace: true,
            },
        )
        .await;
    assert!(reg.ok);
    assert_eq!(reg.result.unwrap()["registered"], json!(["lookup_ticket"]));

    let (listed, _) = client.call("host_tool.list", &json!({})).await;
    assert!(listed.ok);
    assert_eq!(listed.result.unwrap()["tools"].as_array().unwrap().len(), 1);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "check OMS-42".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut observed_events = Vec::new();
    let mut reverse_invoked = false;
    let prompt_response = loop {
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(event) => observed_events.push(event),
            RpcFrame::Request(rev_req) if rev_req.method == METHOD_HOST_TOOL_INVOKE => {
                reverse_invoked = true;
                let parsed: HostToolInvokeParams = serde_json::from_value(rev_req.params).unwrap();
                assert_eq!(parsed.name, tool_name);
                assert_eq!(parsed.arguments["ticket"], "OMS-42");

                let reply = RpcResponse::ok_typed(
                    rev_req.id,
                    METHOD_HOST_TOOL_INVOKE,
                    &HostToolInvokeResult::text("OMS-42: OPEN"),
                )
                .unwrap();
                client.send_frame(&RpcFrame::Response(reply)).await;
            }
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => break resp,
            other => panic!("unexpected frame during host tool callback: {other:?}"),
        }
    };

    assert!(reverse_invoked);
    assert!(prompt_response.ok);
    let event_names: Vec<&str> = observed_events.iter().map(RpcEvent::event_name).collect();
    assert_eq!(
        event_names,
        vec![
            "turn.start",
            "tool.start",
            "tool.progress",
            "tool.end",
            "text.delta",
            "turn.end"
        ]
    );
    let delta_text = observed_events
        .iter()
        .find_map(|event| match &event.payload {
            RpcEventPayload::TextDelta(delta) => Some(delta.delta.as_str()),
            _ => None,
        })
        .unwrap();
    assert_eq!(delta_text, "result=OMS-42: OPEN");

    let (unreg, _) = client
        .call(
            "host_tool.unregister",
            &HostToolUnregisterParams {
                names: vec![tool_name],
            },
        )
        .await;
    assert!(unreg.ok);
    assert_eq!(unreg.result.unwrap()["remaining"], json!([]));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct HostUriCallbackRuntime;

#[async_trait]
impl RpcRuntimeHost for HostUriCallbackRuntime {
    fn capabilities(&self) -> RpcServerCapabilities {
        RpcServerCapabilities {
            host_uris: true,
            ..RpcServerCapabilities::default()
        }
    }

    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        let run_id = RunId::initial();
        let turn_id = TurnId::initial();

        // Attempting to write to a read-only scheme must fail closed before reaching the wire.
        let readonly_err = ctx
            .write_host_uri(HostUriWriteParams {
                uri: "readonlydb://row/1".to_owned(),
                content: "denied".to_owned(),
            })
            .await
            .unwrap_err();
        assert_eq!(readonly_err.code(), RpcErrorCode::PermissionDenied);

        let read = ctx
            .read_host_uri(HostUriReadParams {
                uri: "notion://spec/42".to_owned(),
            })
            .await?;
        let written = ctx
            .write_host_uri(HostUriWriteParams {
                uri: "notion://spec/42".to_owned(),
                content: format!("{}\n+updated", read.content),
            })
            .await?;

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: format!("wrote {} bytes", written.written_bytes),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id,
                turn_id,
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;

        Ok(PromptResult {
            session_id: sid,
            run_id,
            turn_id,
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn host_owned_uri_registration_blocks_reserved_schemes_and_roundtrips_read_and_write() {
    let host = Arc::new(HostUriCallbackRuntime);
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    for reserved in ["file", "http", "https", "skill", "oms", "javascript"] {
        let (denied, _) = client
            .call(
                "uri.register",
                &json!({
                    "schemes": [{ "scheme": reserved, "writable": false }],
                    "replace": false
                }),
            )
            .await;
        assert!(!denied.ok, "reserved scheme `{reserved}` must be rejected");
        assert_eq!(denied.error.unwrap().code, RpcErrorCode::InvalidParams);
    }

    let (registered, _) = client
        .call(
            "uri.register",
            &HostUriRegisterParams {
                schemes: vec![
                    HostUriSchemeDefinition {
                        scheme: HostUriScheme::new("notion").unwrap(),
                        description: Some("Host Notion workspace".to_owned()),
                        writable: true,
                        immutable: false,
                    },
                    HostUriSchemeDefinition {
                        scheme: HostUriScheme::new("readonlydb").unwrap(),
                        description: Some("Read-only database".to_owned()),
                        writable: false,
                        immutable: true,
                    },
                ],
                replace: true,
            },
        )
        .await;
    assert!(registered.ok);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "update notion spec".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut saw_read = false;
    let mut saw_write = false;
    let resp = loop {
        match client.read_frame().await.unwrap() {
            RpcFrame::Request(rev_req) if rev_req.method == METHOD_URI_READ => {
                saw_read = true;
                let parsed: HostUriReadParams = serde_json::from_value(rev_req.params).unwrap();
                assert_eq!(parsed.uri, "notion://spec/42");
                let reply = RpcResponse::ok_typed(
                    rev_req.id,
                    METHOD_URI_READ,
                    &HostUriReadResult {
                        content: "# Spec".to_owned(),
                        content_type: "text/markdown".to_owned(),
                        immutable: false,
                        notes: Vec::new(),
                    },
                )
                .unwrap();
                client.send_frame(&RpcFrame::Response(reply)).await;
            }
            RpcFrame::Request(rev_req) if rev_req.method == METHOD_URI_WRITE => {
                saw_write = true;
                let parsed: HostUriWriteParams = serde_json::from_value(rev_req.params).unwrap();
                assert_eq!(parsed.content, "# Spec\n+updated");
                let reply = RpcResponse::ok_typed(
                    rev_req.id,
                    METHOD_URI_WRITE,
                    &HostUriWriteResult {
                        written_bytes: parsed.content.len(),
                    },
                )
                .unwrap();
                client.send_frame(&RpcFrame::Response(reply)).await;
            }
            RpcFrame::Event(_) => {}
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => break resp,
            other => panic!("unexpected frame during URI reverse RPC: {other:?}"),
        }
    };

    assert!(saw_read);
    assert!(saw_write);
    assert!(resp.ok);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct TimeoutHostToolRuntime;

#[async_trait]
impl RpcRuntimeHost for TimeoutHostToolRuntime {
    fn capabilities(&self) -> RpcServerCapabilities {
        RpcServerCapabilities {
            host_tools: true,
            ..RpcServerCapabilities::default()
        }
    }

    async fn prompt(
        &self,
        _params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let _ = ctx
            .invoke_host_tool(HostToolInvokeParams {
                tool_call_id: LogicalCallId::initial(),
                name: HostToolName::new("slow_tool").unwrap(),
                arguments: json!({}),
            })
            .await?;
        Err(RpcError::internal("expected timeout"))
    }
}

#[tokio::test]
async fn reverse_rpc_timeout_emits_cancel_event_and_returns_timeout_error() {
    let host = Arc::new(TimeoutHostToolRuntime);
    let config = RpcServerConfig::default().with_reverse_rpc_timeout(Duration::from_millis(40));
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    let (reg, _) = client
        .call(
            "host_tool.register",
            &HostToolRegisterParams {
                tools: vec![HostToolDefinition {
                    name: HostToolName::new("slow_tool").unwrap(),
                    description: "never replies".to_owned(),
                    parameters: json!({ "type": "object" }),
                    label: None,
                    read_only: true,
                }],
                replace: true,
            },
        )
        .await;
    assert!(reg.ok);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "call slow tool".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let rev_id = match client.read_frame().await.unwrap() {
        RpcFrame::Request(req) => {
            assert_eq!(req.method, METHOD_HOST_TOOL_INVOKE);
            req.id.unwrap()
        }
        other => panic!("expected reverse request, got {other:?}"),
    };

    // Intentionally do not answer `rev_id`; verify `host_tool.cancel` + Timeout response.
    let mut saw_cancel = false;
    let resp = loop {
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(event) => {
                if let RpcEventPayload::HostToolCancel(cancel) = event.payload {
                    assert_eq!(cancel.target_request_id, rev_id);
                    saw_cancel = true;
                }
            }
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => break resp,
            other => panic!("unexpected frame waiting for timeout: {other:?}"),
        }
    };

    assert!(saw_cancel);
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().code, RpcErrorCode::Timeout);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct PermissionAndDialogRuntime {
    approved_once: AtomicBool,
    bad_option_denied: AtomicBool,
    high_risk_blocked: AtomicBool,
}

impl PermissionAndDialogRuntime {
    fn new() -> Self {
        Self {
            approved_once: AtomicBool::new(false),
            bad_option_denied: AtomicBool::new(false),
            high_risk_blocked: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl RpcRuntimeHost for PermissionAndDialogRuntime {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);

        // 1. Non-security dialog round-trip.
        let dialog_reply = ctx
            .request_dialog(DialogPrompt {
                session_id: Some(sid),
                kind: RpcDialogKind::Select,
                title: "Choose theme".to_owned(),
                message: None,
                options: vec!["dark".to_owned(), "light".to_owned()],
                placeholder: None,
                timeout: None,
            })
            .await?;
        assert_eq!(
            dialog_reply,
            RpcDialogResponse::Selected {
                index: 0,
                value: Some("dark".to_owned()),
            }
        );

        // 2. High-risk destructive & critical requests fail closed immediately (hard_denial = true)
        //    without emitting `permission.request` on the wire.
        let critical = sample_approval_request(
            "appr-critical",
            ApprovalSeverity::Critical,
            vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
        );
        let secret_use = sample_approval_request(
            "appr-secret",
            ApprovalSeverity::Medium,
            vec![CapabilitySpec::SecretUse {
                secret_handle: SecretHandleId::new("sec-1").unwrap(),
                destination_origin: "https://api.example.invalid".to_owned(),
                operation: "get".to_owned(),
            }],
        );
        let net_spawn = sample_approval_request(
            "appr-net-spawn",
            ApprovalSeverity::High,
            vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![ResourceHandleId::new("prog-sh").unwrap()],
                allow_network: true,
            }],
        );
        let delegate = sample_approval_request(
            "appr-delegate",
            ApprovalSeverity::Medium,
            vec![CapabilitySpec::Delegate {
                delegatable: Vec::new(),
                max_depth: 1,
            }],
        );
        for blocked in [critical, secret_use, net_spawn, delegate] {
            let decision = ctx.request_permission(blocked).await.unwrap();
            assert!(
                matches!(
                    decision,
                    ApprovalDecision::Denied {
                        hard_denial: true,
                        ..
                    }
                ),
                "expected hard fail-closed denial, got {decision:?}"
            );
        }
        self.high_risk_blocked.store(true, Ordering::SeqCst);

        // 3. Normal approval round-trip bound to AuthorizationBinding.
        let write_req = sample_approval_request(
            "appr-write-file",
            ApprovalSeverity::Medium,
            vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                max_write_bytes: Some(4096),
            }],
        );
        let expected_binding = write_req.binding.clone();
        let decision = ctx.request_permission(write_req).await.unwrap();
        match decision {
            ApprovalDecision::ApprovedOnce { binding, .. } => {
                assert_eq!(binding, expected_binding);
                self.approved_once.store(true, Ordering::SeqCst);
            }
            other => panic!("expected ApprovedOnce, got {other:?}"),
        }

        // 4. Unknown option_id fails closed to Denied.
        let unknown_opt_req = sample_approval_request(
            "appr-bad-opt",
            ApprovalSeverity::Low,
            vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                max_write_bytes: Some(1024),
            }],
        );
        let bad_decision = ctx.request_permission(unknown_opt_req).await.unwrap();
        assert!(matches!(
            bad_decision,
            ApprovalDecision::Denied {
                hard_denial: false,
                ..
            }
        ));
        self.bad_option_denied.store(true, Ordering::SeqCst);

        Ok(PromptResult {
            session_id: sid,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn permission_and_dialog_roundtrip_enforces_strict_isolation_and_fail_closed_policy() {
    let host = Arc::new(PermissionAndDialogRuntime::new());
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "run dialog and permission flow".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut prompt_resp = None;
    while prompt_resp.is_none() {
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(event) => match event.payload {
                RpcEventPayload::DialogRequest(dialog) => {
                    let (resp, _) = client
                        .call(
                            "dialog.respond",
                            &DialogRespondParams {
                                dialog_id: dialog.dialog_id,
                                response: RpcDialogResponse::Selected {
                                    index: 0,
                                    value: Some("dark".to_owned()),
                                },
                            },
                        )
                        .await;
                    assert!(resp.ok);
                }
                RpcEventPayload::PermissionRequest(perm) => {
                    // Verify blocked high-risk requests NEVER appeared on the wire.
                    assert_ne!(perm.approval_id.as_str(), "appr-critical");
                    assert_ne!(perm.approval_id.as_str(), "appr-secret");
                    assert_ne!(perm.approval_id.as_str(), "appr-net-spawn");
                    assert_ne!(perm.approval_id.as_str(), "appr-delegate");

                    if perm.approval_id.as_str() == "appr-write-file" {
                        // R16: `dialog.respond` MUST NOT be able to resolve a pending approval.
                        let (spoof, _) = client
                            .call(
                                "dialog.respond",
                                &DialogRespondParams {
                                    dialog_id: RpcDialogId::new("appr-write-file").unwrap(),
                                    response: RpcDialogResponse::Confirmed { confirmed: true },
                                },
                            )
                            .await;
                        assert!(!spoof.ok);
                        assert_eq!(spoof.error.unwrap().code, RpcErrorCode::NotFound);

                        // Mismatched approval_id fails closed with ApprovalMismatch.
                        let (mismatch, _) = client
                            .call(
                                "permission.respond",
                                &PermissionRespondParams {
                                    approval_id: RpcApprovalId::new("appr-wrong").unwrap(),
                                    outcome: RpcPermissionOutcome::Selected {
                                        option_id: "allow_once".to_owned(),
                                    },
                                },
                            )
                            .await;
                        assert!(!mismatch.ok);
                        assert_eq!(mismatch.error.unwrap().code, RpcErrorCode::ApprovalMismatch);

                        // Legitimate approval succeeds.
                        let (approved, _) = client
                            .call(
                                "permission.respond",
                                &PermissionRespondParams {
                                    approval_id: perm.approval_id,
                                    outcome: RpcPermissionOutcome::Selected {
                                        option_id: "allow_once".to_owned(),
                                    },
                                },
                            )
                            .await;
                        assert!(approved.ok);
                    } else if perm.approval_id.as_str() == "appr-bad-opt" {
                        let (reply, _) = client
                            .call(
                                "permission.respond",
                                &PermissionRespondParams {
                                    approval_id: perm.approval_id,
                                    outcome: RpcPermissionOutcome::Selected {
                                        option_id: "forged_option".to_owned(),
                                    },
                                },
                            )
                            .await;
                        assert!(reply.ok);
                    }
                }
                _ => {}
            },
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => {
                prompt_resp = Some(resp);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    assert!(prompt_resp.unwrap().ok);
    assert!(host.high_risk_blocked.load(Ordering::SeqCst));
    assert!(host.approved_once.load(Ordering::SeqCst));
    assert!(host.bad_option_denied.load(Ordering::SeqCst));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct SecretStreamingRuntime;

#[async_trait]
impl RpcRuntimeHost for SecretStreamingRuntime {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        let run_id = RunId::initial();
        let turn_id = TurnId::initial();

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnStart(TurnStartEvent { run_id, turn_id }),
        )
        .await?;

        // Secret split across two consecutive `text.delta` frames.
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: "token=sk-test-split-".to_owned(),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: "secret-0123456789 and Bearer fake-bearer-token-987654321".to_owned(),
            }),
        )
        .await?;

        // Pattern-matched secrets and sensitive JSON fields alongside safe metadata fields.
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::SubagentEvent(SubagentEvent {
                subagent_id: SubagentId::new("sub-sec").unwrap(),
                kind: SubagentEventKind::Progress,
                summary: "key ghp_FakeGitHubToken0123456789".to_owned(),
                payload: Some(json!({
                    "access_token": "fake-oauth-value-xyz",
                    "secret_handle": "sec-openai-1",
                    "estimated_tokens": 42,
                    "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEY\n-----END RSA PRIVATE KEY-----"
                })),
            }),
        )
        .await?;

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::Error(ErrorEvent {
                code: RpcErrorCode::InternalError,
                message: "upstream api_key=fake-key-abcdef012345 failed".to_owned(),
                run_id: Some(run_id),
                turn_id: Some(turn_id),
            }),
        )
        .await?;

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id,
                turn_id,
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;

        Ok(PromptResult {
            session_id: sid,
            run_id,
            turn_id,
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn event_streaming_redacts_split_literal_secrets_and_pattern_tokens_and_respects_filter() {
    let fake_split_secret = "sk-test-split-secret-0123456789";
    let redactor = RpcSecretRedactor::empty();
    redactor
        .protect_literal("fake-split-key", fake_split_secret)
        .unwrap();

    // CS-54: Debug formatting must NEVER expose registered secret literals.
    let debug_str = format!("{redactor:?}");
    assert!(!debug_str.contains(fake_split_secret));
    assert!(!debug_str.contains("0123456789"));

    let config = RpcServerConfig::default().with_redactor(redactor);
    let host = Arc::new(SecretStreamingRuntime);
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "stream secrets".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut raw_wire_lines = Vec::new();
    let mut parsed_events = Vec::new();
    loop {
        let line = client.read_raw_line().await.unwrap();
        raw_wire_lines.push(line.clone());
        match serde_json::from_str::<RpcFrame>(line.trim()).unwrap() {
            RpcFrame::Event(event) => parsed_events.push(event),
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => {
                assert!(resp.ok);
                break;
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    let full_wire = raw_wire_lines.join("");
    for forbidden in [
        fake_split_secret,
        "sk-test-split-",
        "secret-0123456789",
        "fake-bearer-token-987654321",
        "ghp_FakeGitHubToken0123456789",
        "fake-oauth-value-xyz",
        "MIIFAKEKEY",
        "fake-key-abcdef012345",
    ] {
        assert!(
            !full_wire.contains(forbidden),
            "forbidden secret fragment `{forbidden}` leaked onto wire:\n{full_wire}"
        );
    }
    assert!(full_wire.contains(RPC_REDACTION_SENTINEL));

    // Safe non-secret metadata fields must remain intact.
    let subagent_payload = parsed_events
        .iter()
        .find_map(|event| match &event.payload {
            RpcEventPayload::SubagentEvent(sub) => sub.payload.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!(subagent_payload["secret_handle"], "sec-openai-1");
    assert_eq!(subagent_payload["estimated_tokens"], 42);
    assert_eq!(subagent_payload["access_token"], RPC_REDACTION_SENTINEL);

    // Event filtering suppresses `text.delta` while never suppressing `error`.
    let (filter_resp, _) = client
        .call(
            "rpc.event_filter",
            &EventFilterParams {
                events: Some(vec!["turn.start".to_owned(), "turn.end".to_owned()]),
            },
        )
        .await;
    assert!(filter_resp.ok);

    let (second_resp, filtered_events) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "filtered".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(second_resp.ok);
    let names: Vec<&str> = filtered_events.iter().map(RpcEvent::event_name).collect();
    assert_eq!(names, vec!["turn.start", "error", "turn.end"]);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct DisconnectPermissionRuntime {
    denied_on_eof: Arc<AtomicBool>,
    prompt_reached_gate: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for DisconnectPermissionRuntime {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        self.prompt_reached_gate.notify_one();
        let req = sample_approval_request(
            "appr-eof-disconnect",
            ApprovalSeverity::Medium,
            vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                max_write_bytes: Some(512),
            }],
        );
        let decision = ctx.request_permission(req).await.unwrap();
        if matches!(decision, ApprovalDecision::Denied { .. }) {
            self.denied_on_eof.store(true, Ordering::SeqCst);
        }
        Ok(PromptResult {
            session_id: sid,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Cancelled),
            queued: false,
        })
    }
}

#[tokio::test]
async fn graceful_eof_shutdown_drains_pipelined_turns_and_fails_closed_pending_callbacks() {
    // Part A: Pipelined requests followed immediately by EOF all complete and flush cleanly.
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let id_hello = client
        .send_request("rpc.hello", &RpcHelloParams::default())
        .await;
    let id_new = client
        .send_request("session.new", &SessionNewParams::default())
        .await;
    let id_prompt = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "pipelined before eof".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let frames = client.close_input().await;
    server_task.await.unwrap().unwrap();

    let response_ids: Vec<RpcRequestId> = frames
        .iter()
        .filter_map(|frame| match frame {
            RpcFrame::Response(resp) if resp.ok => resp.id.clone(),
            _ => None,
        })
        .collect();
    assert!(response_ids.contains(&id_hello));
    assert!(response_ids.contains(&id_new));
    assert!(response_ids.contains(&id_prompt));

    // Part B: EOF while `permission.request` is pending immediately fails closed without hanging.
    let denied_on_eof = Arc::new(AtomicBool::new(false));
    let reached = Arc::new(Notify::new());
    let eof_host = Arc::new(DisconnectPermissionRuntime {
        denied_on_eof: Arc::clone(&denied_on_eof),
        prompt_reached_gate: Arc::clone(&reached),
    });
    let (mut client_b, server_task_b) =
        RpcTestClient::spawn_server(eof_host, RpcServerConfig::default());

    let _prompt_id_b = client_b
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "await approval then disconnect".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    // Wait until `permission.request` is emitted on the wire, then drop stdin (EOF).
    match client_b.read_frame().await.unwrap() {
        RpcFrame::Event(event) => assert_eq!(event.event_name(), "permission.request"),
        other => panic!("expected permission.request event, got {other:?}"),
    }

    let _trailing = client_b.close_input().await;
    tokio::time::timeout(Duration::from_secs(2), server_task_b)
        .await
        .expect("server hung on EOF with pending permission request")
        .unwrap()
        .unwrap();
    assert!(denied_on_eof.load(Ordering::SeqCst));
}

#[test]
fn engine_event_mapper_translates_all_variants_without_escalating_host_ui_to_permission() {
    let sid = SessionId::initial();
    let bid = BranchId::initial();
    let rid = RunId::initial();
    let tid = TurnId::initial();
    let call_id = LogicalCallId::initial();

    let cases: Vec<(EngineEvent, &str)> = vec![
        (
            EngineEvent::SessionReady {
                session_id: sid,
                branch_id: bid,
                lease_epoch: LeaseEpoch::initial(),
            },
            "session.ready",
        ),
        (
            EngineEvent::TurnStarted {
                session_id: sid,
                run_id: rid,
                turn_id: tid,
            },
            "turn.start",
        ),
        (
            EngineEvent::AssistantTextDelta {
                session_id: sid,
                turn_id: tid,
                delta: "hi".to_owned(),
            },
            "text.delta",
        ),
        (
            EngineEvent::AssistantReasoningDelta {
                session_id: sid,
                run_id: rid,
                turn_id: tid,
                delta: "thinking".to_owned(),
            },
            "thinking.delta",
        ),
        (
            EngineEvent::ToolCallStatus {
                session_id: sid,
                turn_id: tid,
                logical_call_id: call_id,
                tool_name: "read".to_owned(),
                state: EffectLifecycleState::Dispatched,
            },
            "tool.start",
        ),
        (
            EngineEvent::ToolProgress(ToolProgressUpdate {
                logical_call_id: call_id,
                message: "reading".to_owned(),
                bytes_processed: Some(10),
                total_bytes: Some(20),
            }),
            "tool.progress",
        ),
        (
            EngineEvent::ToolCallFinished {
                session_id: sid,
                turn_id: tid,
                result: ToolResultBlock {
                    logical_call_id: call_id,
                    provider_call_id: None,
                    provider_item_id: None,
                    tool_name: "read".to_owned(),
                    outcome: ToolOutcome::Completed {
                        output: ToolOutput::text("ok"),
                    },
                },
            },
            "tool.end",
        ),
        (
            EngineEvent::TurnCompleted {
                session_id: sid,
                run_id: rid,
                turn_id: tid,
                finish_reason: ProviderFinishReason::Stop,
            },
            "turn.end",
        ),
        (
            EngineEvent::TurnFailed {
                session_id: sid,
                run_id: rid,
                turn_id: tid,
                code: "provider_error".to_owned(),
                message: "boom".to_owned(),
            },
            "error",
        ),
        (
            EngineEvent::HostUiRequested(HostUiRequest::SelectOption {
                request_id: "ui-1".to_owned(),
                prompt: "pick".to_owned(),
                options: vec!["a".to_owned()],
            }),
            "dialog.request",
        ),
        (
            EngineEvent::HostUiRequested(HostUiRequest::PromptInput {
                request_id: "ui-2".to_owned(),
                prompt: "enter".to_owned(),
                placeholder: Some("value".to_owned()),
            }),
            "dialog.request",
        ),
        (
            EngineEvent::HostUiRequested(HostUiRequest::Notify {
                request_id: "ui-3".to_owned(),
                title: "note".to_owned(),
                body: "done".to_owned(),
            }),
            "dialog.request",
        ),
        (
            EngineEvent::Warning {
                code: "context_near_limit".to_owned(),
                message: "approaching token budget".to_owned(),
            },
            "error",
        ),
        (
            EngineEvent::Error {
                code: "provider_disconnected".to_owned(),
                message: "upstream stream terminated".to_owned(),
            },
            "error",
        ),
    ];

    for (engine_event, expected_name) in cases {
        let (_, mapped) = map_engine_event_to_rpc(&engine_event);
        assert_eq!(mapped.event_name(), expected_name);
        if matches!(engine_event, EngineEvent::HostUiRequested(_)) {
            assert!(
                !matches!(mapped, RpcEventPayload::PermissionRequest(_)),
                "HostUiRequested must NEVER escalate to PermissionRequest (R16)"
            );
        }
    }

    // Verify RpcErrorBody round-trips cleanly.
    let err_body = RpcErrorBody::new(RpcErrorCode::Timeout, "timed out").with_retryable(true);
    let encoded = serde_json::to_string(&err_body).unwrap();
    let decoded: RpcErrorBody = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, err_body);
}

struct BlockingTurnRuntime {
    started: Arc<Notify>,
    release: Arc<Notify>,
    steered: AtomicBool,
    aborted: AtomicBool,
}

impl BlockingTurnRuntime {
    fn new() -> Self {
        Self {
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            steered: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl RpcRuntimeHost for BlockingTurnRuntime {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        if params.streaming_behavior == Some(StreamingBehavior::FollowUp) {
            return Ok(PromptResult {
                session_id: sid,
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
                finish_reason: None,
                queued: true,
            });
        }
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnStart(TurnStartEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
            }),
        )
        .await?;
        self.started.notify_one();
        self.release.notified().await;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
                finish_reason: ProviderFinishReason::Cancelled,
            }),
        )
        .await?;
        Ok(PromptResult {
            session_id: sid,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Cancelled),
            queued: false,
        })
    }

    async fn steer(
        &self,
        params: SteerParams,
        _ctx: RpcContext,
    ) -> Result<oms_frontend_rpc::SteerResult, RpcError> {
        self.steered.store(true, Ordering::SeqCst);
        Ok(oms_frontend_rpc::SteerResult {
            accepted: true,
            session_id: params.session_id.unwrap_or_else(SessionId::initial),
            run_id: params.run_id,
        })
    }

    async fn abort(
        &self,
        params: oms_frontend_rpc::AbortParams,
        _ctx: RpcContext,
    ) -> Result<oms_frontend_rpc::AbortResult, RpcError> {
        self.aborted.store(true, Ordering::SeqCst);
        self.release.notify_one();
        Ok(oms_frontend_rpc::AbortResult {
            aborted: true,
            session_id: params.session_id.unwrap_or_else(SessionId::initial),
        })
    }
}

#[tokio::test]
async fn busy_session_rejects_concurrent_untagged_prompt_and_allows_steering_and_abort() {
    let host = Arc::new(BlockingTurnRuntime::new());
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

    let first_prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "long running task".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    // Wait for turn.start so the turn is provably active.
    match client.read_frame().await.unwrap() {
        RpcFrame::Event(event) => assert_eq!(event.event_name(), "turn.start"),
        other => panic!("expected turn.start, got {other:?}"),
    }

    // Concurrent prompt without streaming_behavior is rejected fail-closed as SessionBusy.
    let (busy_resp, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "collide".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(!busy_resp.ok);
    assert_eq!(busy_resp.error.unwrap().code, RpcErrorCode::SessionBusy);

    // Prompt with streaming_behavior=follow_up succeeds concurrently.
    let (queued_resp, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "afterward".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: Some(StreamingBehavior::FollowUp),
            },
        )
        .await;
    assert!(queued_resp.ok);
    assert_eq!(queued_resp.result.unwrap()["queued"], true);

    // Live steering and abort execute concurrently without waiting for the prompt to finish.
    let (steer_resp, _) = client
        .call(
            "steer",
            &SteerParams {
                session_id: Some(SessionId::initial()),
                run_id: Some(RunId::initial()),
                text: "pivot".to_owned(),
            },
        )
        .await;
    assert!(steer_resp.ok);
    assert!(host.steered.load(Ordering::SeqCst));

    let (abort_resp, _) = client.call("abort", &json!({})).await;
    assert!(abort_resp.ok);
    assert!(host.aborted.load(Ordering::SeqCst));

    let (first_done, _) = client.wait_for_response(&first_prompt_id).await;
    assert!(first_done.ok);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct MinimalDefaultHost;

#[async_trait]
impl RpcRuntimeHost for MinimalDefaultHost {}

#[tokio::test]
async fn default_runtime_host_methods_fail_closed_with_not_supported() {
    let host = Arc::new(MinimalDefaultHost);
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    for (method, params) in [
        ("session.info", json!({})),
        ("model.list", json!({})),
        ("notes.list", json!({})),
        ("todo.list", json!({})),
        ("subagent.list", json!({})),
        ("jobs.list", json!({})),
        ("auth.status", json!({})),
        ("compact", json!({})),
        ("host_tool.register", json!({ "tools": [] })),
        ("uri.register", json!({ "schemes": [] })),
        (
            "prompt",
            json!({ "text": "look", "attachments": [{ "kind": "uri", "uri": "notion://page/1" }] }),
        ),
    ] {
        let (resp, _) = client.call(method, &params).await;
        assert!(!resp.ok, "`{method}` should fail closed by default");
        assert_eq!(resp.error.unwrap().code, RpcErrorCode::NotSupported);
    }

    let (hello, _) = client.call("rpc.hello", &json!({})).await;
    let capabilities = &hello.result.unwrap()["capabilities"];
    for unsupported in ["host_tools", "host_uris", "attachments"] {
        assert_eq!(capabilities[unsupported], false, "{unsupported}");
    }

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct ScopedPermissionRuntime {
    scoped_approved: AtomicBool,
    high_severity_allow_always_denied: AtomicBool,
}

#[async_trait]
impl RpcRuntimeHost for ScopedPermissionRuntime {
    async fn prompt(
        &self,
        _params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let low_req = sample_approval_request(
            "appr-low-scope",
            ApprovalSeverity::Low,
            vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
        );
        let low_decision = ctx.request_permission(low_req).await.unwrap();
        if matches!(
            low_decision,
            ApprovalDecision::ApprovedForScope {
                scope: ExecutionContextScope::UserGlobal,
                ..
            }
        ) {
            self.scoped_approved.store(true, Ordering::SeqCst);
        }

        let high_req = sample_approval_request(
            "appr-high-no-always",
            ApprovalSeverity::High,
            vec![CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                max_write_bytes: Some(1024),
            }],
        );
        let high_decision = ctx.request_permission(high_req).await.unwrap();
        if matches!(high_decision, ApprovalDecision::Denied { .. }) {
            self.high_severity_allow_always_denied
                .store(true, Ordering::SeqCst);
        }

        Ok(PromptResult {
            session_id: SessionId::initial(),
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn permission_allow_always_scopes_low_severity_and_fails_closed_on_high_severity() {
    let host = Arc::new(ScopedPermissionRuntime {
        scoped_approved: AtomicBool::new(false),
        high_severity_allow_always_denied: AtomicBool::new(false),
    });
    let config = RpcServerConfig::default().with_permission_policy(RpcPermissionPolicy {
        scope_for_allow_always: Some(ExecutionContextScope::UserGlobal),
        ..RpcPermissionPolicy::default()
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(Arc::clone(&host), config);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "test scoped approval".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    loop {
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(event) => {
                if let RpcEventPayload::PermissionRequest(perm) = event.payload {
                    let has_allow_always = perm
                        .options
                        .iter()
                        .any(|opt| opt.option_id == "allow_always");
                    if perm.approval_id.as_str() == "appr-low-scope" {
                        assert!(has_allow_always);
                    } else if perm.approval_id.as_str() == "appr-high-no-always" {
                        assert!(!has_allow_always);
                    }
                    // Attempt `allow_always` on both: succeeds for Low, fails closed for High.
                    let (reply, _) = client
                        .call(
                            "permission.respond",
                            &PermissionRespondParams {
                                approval_id: perm.approval_id,
                                outcome: RpcPermissionOutcome::Selected {
                                    option_id: "allow_always".to_owned(),
                                },
                            },
                        )
                        .await;
                    assert!(reply.ok);
                }
            }
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&prompt_id) => {
                assert!(resp.ok);
                break;
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    assert!(host.scoped_approved.load(Ordering::SeqCst));
    assert!(
        host.high_severity_allow_always_denied
            .load(Ordering::SeqCst)
    );

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[test]
fn bounded_ids_and_config_limits_reject_malformed_inputs_fail_closed() {
    for bad_id in [
        "",
        " padded",
        "padded ",
        "bad\0nul",
        "bad\nline",
        &"a".repeat(200),
    ] {
        assert_eq!(
            RpcRequestId::new(bad_id).unwrap_err().code(),
            RpcErrorCode::InvalidParams
        );
    }
    for bad_tool in ["", "-dash", "has space", "bad/slash"] {
        assert_eq!(
            HostToolName::new(bad_tool).unwrap_err().code(),
            RpcErrorCode::InvalidParams
        );
    }
    for bad_scheme in ["", "1digit", "bad_under", "a".repeat(40).as_str()] {
        assert_eq!(
            HostUriScheme::new(bad_scheme).unwrap_err().code(),
            RpcErrorCode::InvalidParams
        );
    }
    assert_eq!(
        HostUriScheme::new("https").unwrap_err().code(),
        RpcErrorCode::PermissionDenied
    );
    assert_eq!(
        RpcServerConfig::default()
            .with_max_line_bytes(32)
            .unwrap_err()
            .code(),
        RpcErrorCode::InvalidParams
    );
    assert_eq!(
        RpcServerConfig::default()
            .with_max_line_bytes(10 * 1024 * 1024)
            .unwrap_err()
            .code(),
        RpcErrorCode::InvalidParams
    );
}
