//! Targeted security, framing resilience, redaction, concurrency, and lifecycle tests for
//! `oms-frontend-rpc`.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalDecision, ApprovalRequest, ApprovalSeverity, ArtifactDigest, AuthorizationBinding,
    BranchId, CapabilityEpoch, CapabilitySpec, CompactionMode, ContentDigest,
    ExecutionContextScope, FsConstraints, LeaseEpoch, LogicalCallId, PolicyEpoch,
    ProviderFinishReason, ResourceHandleId, RunId, SecretHandleId, SessionId, SessionNoteId,
    SpeculationClass, TurnId,
};
use oms_frontend_rpc::{
    AuthLoginParams, CompactParams, CompactResult, ConfigGetParams, ConfigSetParams,
    ConfigSetResult, DialogBroker, DialogPrompt, HostToolDefinition, HostToolInvokeParams,
    HostToolName, HostToolRegisterParams, HostToolRegistry, HostToolUnregisterParams,
    HostUriRegisterParams, HostUriRegistry, HostUriScheme, HostUriSchemeDefinition,
    HostUriUnregisterParams, InMemoryRpcHost, MAX_ACTIVE_DELTA_STREAMS, MAX_CONCURRENT_RPC_TASKS,
    MIN_ALLOWED_RPC_LINE_BYTES, NotesAddParams, PermissionRespondParams, PromptParams,
    PromptResult, ProviderId, RPC_REDACTION_SENTINEL, RetryParams, RetryResult, ReverseRpcBridge,
    ReverseRpcTransport, RpcApprovalId, RpcAuthLoginMode, RpcContext, RpcDialogKind, RpcError,
    RpcErrorCode, RpcEvent, RpcEventEmitter, RpcEventPayload, RpcFrame, RpcPermissionGate,
    RpcPermissionOutcome, RpcPermissionPolicy, RpcRequest, RpcRequestId, RpcResponse,
    RpcRuntimeHost, RpcSecretRedactor, RpcServer, RpcServerCapabilities, RpcServerConfig,
    SessionBranchParams, SessionExportFormat, SessionExportParams, SessionInfoParams,
    SessionInfoResult, SessionListParams, SessionNewParams, SessionNewResult, SessionTreeParams,
    StreamingBehavior, SubagentEvent, SubagentEventKind, SubagentId, TextDeltaEvent,
    ThinkingDeltaEvent, TurnEndEvent, TurnStartEvent,
};
use oms_sdk::{Clock, FixedClock, TrustedApprovalChannel};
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
        let (client_io, server_io) = tokio::io::duplex(512 * 1024);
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
        RpcRequestId::new(format!("sec-{num}")).unwrap()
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

    async fn call<P: Serialize>(
        &mut self,
        method: &str,
        params: &P,
    ) -> (RpcResponse, Vec<RpcEvent>) {
        let id = self.send_request(method, params).await;
        self.wait_for_response(&id).await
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

fn build_approval_request(
    approval_id: &str,
    severity: ApprovalSeverity,
    capabilities: Vec<CapabilitySpec>,
    speculation_class: SpeculationClass,
) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: approval_id.to_owned(),
        severity,
        summary: format!("approve {approval_id}"),
        requested_capabilities: capabilities,
        binding: AuthorizationBinding {
            module_digest: ArtifactDigest::sha256_of(b"test-module"),
            tool_id: "test.tool".to_owned(),
            finalized_op_digest: ContentDigest::sha256_of(b"test-op"),
            resolved_resource_ids: vec![ResourceHandleId::new("workspace-root").unwrap()],
            logical_call_id: LogicalCallId::initial(),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        },
        speculation_class,
    }
}

// ============================================================================
// Issue 1: Unbounded method echo and minimum line bytes resilience
// ============================================================================

struct HoldTurnHost {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for HoldTurnHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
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
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;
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
async fn huge_method_frames_and_min_line_bytes_do_not_crash_server_or_abort_in_flight_turns() {
    // Part A: Valid-sized (<= 1 MiB) frames with huge `method` strings must return bounded
    // structured errors without terminating the read loop or aborting active turns.
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let host = Arc::new(HoldTurnHost {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "keep alive".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Event(evt) => assert_eq!(evt.event_name(), "turn.start"),
        other => panic!("expected turn.start, got {other:?}"),
    }

    let huge_method = "m".repeat(200_000);
    let oversized_request = format!(
        "{{\"type\":\"request\",\"id\":\"bad-req\",\"method\":\"{huge_method}\",\"params\":{{}}}}\n"
    );
    client.send_raw_bytes(oversized_request.as_bytes()).await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.id.as_ref().map(RpcRequestId::as_str), Some("bad-req"));
            assert_eq!(resp.method, "invalid_method");
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::InvalidRequest);
        }
        other => panic!("expected invalid_request response, got {other:?}"),
    }

    let malformed_envelope =
        format!("{{\"type\":\"bogus\",\"id\":\"bad-env\",\"method\":\"{huge_method}\"}}\n");
    client.send_raw_bytes(malformed_envelope.as_bytes()).await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.id.as_ref().map(RpcRequestId::as_str), Some("bad-env"));
            assert_eq!(resp.method, "invalid_method");
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::InvalidRequest);
        }
        other => panic!("expected invalid_request response, got {other:?}"),
    }

    // In-flight turn finishes cleanly after malformed huge-method frames.
    release.notify_one();
    let (prompt_done, prompt_events) = client.wait_for_response(&prompt_id).await;
    assert!(prompt_done.ok);
    assert!(
        prompt_events
            .iter()
            .any(|evt| evt.event_name() == "turn.end")
    );

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();

    // Part B: Minimum configurable `max_line_bytes` rejects old 128B and survives oversized
    // inbound + outbound frames cleanly.
    assert_eq!(
        RpcServerConfig::default()
            .with_max_line_bytes(128)
            .unwrap_err()
            .code(),
        RpcErrorCode::InvalidParams
    );

    let min_config = RpcServerConfig::default()
        .with_max_line_bytes(MIN_ALLOWED_RPC_LINE_BYTES)
        .unwrap();
    let (mut min_client, min_server) =
        RpcTestClient::spawn_server(Arc::new(InMemoryRpcHost::new()), min_config);

    // Oversized inbound frame at MIN_ALLOWED_RPC_LINE_BYTES produces FrameTooLarge and stays live.
    let too_big_in = format!(
        "{{\"type\":\"request\",\"id\":\"big\",\"method\":\"rpc.ping\",\"params\":{{\"pad\":\"{}\"}}}}\n",
        "x".repeat(MIN_ALLOWED_RPC_LINE_BYTES)
    );
    min_client.send_raw_bytes(too_big_in.as_bytes()).await;
    match min_client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::FrameTooLarge);
        }
        other => panic!("expected frame_too_large response, got {other:?}"),
    }

    // Oversized outbound response with maximally escaped 128-quote `id` still emits a bounded
    // fallback response instead of killing the server.
    let (cfg_resp, _) = min_client
        .call(
            "config.set",
            &ConfigSetParams {
                key: "big.blob".to_owned(),
                value: json!("v".repeat(300)),
            },
        )
        .await;
    assert!(cfg_resp.ok);

    let escaped_id = RpcRequestId::new("\"".repeat(128)).unwrap();
    let big_get =
        RpcRequest::with_typed_params(escaped_id, "config.get", &ConfigGetParams { key: None })
            .unwrap();
    min_client.send_frame(&RpcFrame::Request(big_get)).await;
    match min_client.read_frame().await.unwrap() {
        RpcFrame::Response(resp) => {
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, RpcErrorCode::FrameTooLarge);
        }
        other => panic!("expected fallback frame_too_large response, got {other:?}"),
    }

    let (pong, _) = min_client.call("rpc.ping", &json!({})).await;
    assert!(pong.ok);

    let _ = min_client.close_input().await;
    min_server.await.unwrap().unwrap();
}

// ============================================================================
// Issue 2: Redaction of quoted JSON strings, object keys, and non-string values
// ============================================================================

#[tokio::test]
async fn wire_redaction_scrubs_quoted_json_secrets_object_keys_and_non_string_values() {
    let redactor = RpcSecretRedactor::empty();
    redactor
        .protect_literal("key-secret", "literal-map-key-secret-99")
        .unwrap();
    let config = RpcServerConfig::default().with_redactor(redactor);
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    // Seed config entries with secret keys and non-string sensitive values, verifying every
    // outbound `config.set` response frame is scrubbed before wire transmission.
    for (key, value, forbidden_fragments, expect_redacted_value) in [
        (
            "sk-live-mapkeysecret0123456789",
            json!("ok"),
            vec!["sk-live-mapkeysecret0123456789"],
            false,
        ),
        (
            "literal-map-key-secret-99",
            json!("ok"),
            vec!["literal-map-key-secret-99"],
            false,
        ),
        ("db.password", json!(12_345_678), vec!["12345678"], true),
        (
            "service.api_key",
            json!({ "value": "nested-raw-secret" }),
            vec!["nested-raw-secret"],
            true,
        ),
        (
            "oauth.token",
            json!(["array-raw-secret"]),
            vec!["array-raw-secret"],
            true,
        ),
    ] {
        let set_id = client
            .send_request(
                "config.set",
                &ConfigSetParams {
                    key: key.to_owned(),
                    value,
                },
            )
            .await;
        let raw_set_line = client.read_raw_line().await.unwrap();
        for forbidden in forbidden_fragments {
            assert!(
                !raw_set_line.contains(forbidden),
                "forbidden secret `{forbidden}` leaked in config.set wire frame:\n{raw_set_line}"
            );
        }
        let parsed_set: RpcFrame = serde_json::from_str(raw_set_line.trim()).unwrap();
        match parsed_set {
            RpcFrame::Response(resp) => {
                assert_eq!(resp.id.as_ref(), Some(&set_id));
                assert!(resp.ok);
                if expect_redacted_value {
                    assert_eq!(resp.result.unwrap()["value"], RPC_REDACTION_SENTINEL);
                }
            }
            other => panic!("expected config.set response, got {other:?}"),
        }
    }

    let cfg_get_id = client
        .send_request("config.get", &ConfigGetParams { key: None })
        .await;
    let raw_cfg_line = client.read_raw_line().await.unwrap();
    let parsed_cfg: RpcFrame = serde_json::from_str(raw_cfg_line.trim()).unwrap();
    match parsed_cfg {
        RpcFrame::Response(resp) => {
            assert_eq!(resp.id.as_ref(), Some(&cfg_get_id));
            assert!(resp.ok);
            let entries = &resp.result.unwrap()["entries"];
            assert_eq!(entries["db.password"], RPC_REDACTION_SENTINEL);
            assert_eq!(entries["service.api_key"], RPC_REDACTION_SENTINEL);
            assert_eq!(entries["oauth.token"], RPC_REDACTION_SENTINEL);
        }
        other => panic!("expected config.get response, got {other:?}"),
    }
    for forbidden in [
        "sk-live-mapkeysecret0123456789",
        "literal-map-key-secret-99",
        "12345678",
        "nested-raw-secret",
        "array-raw-secret",
    ] {
        assert!(
            !raw_cfg_line.contains(forbidden),
            "forbidden secret `{forbidden}` leaked in config.get wire frame:\n{raw_cfg_line}"
        );
    }

    // Prompt containing serialized JSON with quoted sensitive key-value pairs; check both
    // `text.delta` stream AND `session.export` JSON output on the wire.
    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: r#"payload={"access_token":"raw-secret-123456","password": "hunter2"}"#
                    .to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    let mut wire_lines = Vec::new();
    loop {
        let line = client.read_raw_line().await.unwrap();
        let frame: RpcFrame = serde_json::from_str(line.trim()).unwrap();
        wire_lines.push(line);
        if matches!(frame, RpcFrame::Response(ref resp) if resp.id.as_ref() == Some(&prompt_id)) {
            break;
        }
    }
    let prompt_wire = wire_lines.join("");
    assert!(!prompt_wire.contains("raw-secret-123456"));
    assert!(!prompt_wire.contains("hunter2"));

    let export_id = client
        .send_request(
            "session.export",
            &SessionExportParams {
                session_id: None,
                format: SessionExportFormat::Json,
            },
        )
        .await;
    let export_line = client.read_raw_line().await.unwrap();
    let export_frame: RpcFrame = serde_json::from_str(export_line.trim()).unwrap();
    match export_frame {
        RpcFrame::Response(resp) => {
            assert_eq!(resp.id.as_ref(), Some(&export_id));
            assert!(resp.ok);
        }
        other => panic!("expected session.export response, got {other:?}"),
    }
    assert!(!export_line.contains("raw-secret-123456"));
    assert!(!export_line.contains("hunter2"));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Issue 3: Capability & SpeculationClass gating on allow_always
// ============================================================================

struct CapabilityGatedPermissionHost {
    all_denied: AtomicBool,
}

#[async_trait]
impl RpcRuntimeHost for CapabilityGatedPermissionHost {
    async fn prompt(
        &self,
        _params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let requests = [
            build_approval_request(
                "appr-local-spawn",
                ApprovalSeverity::Low,
                vec![CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![ResourceHandleId::new("prog-ls").unwrap()],
                    allow_network: false,
                }],
                SpeculationClass::None,
            ),
            build_approval_request(
                "appr-effectful",
                ApprovalSeverity::Low,
                vec![CapabilitySpec::FsRead {
                    root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                    subpath: None,
                    constraints: FsConstraints::default(),
                }],
                SpeculationClass::Effectful,
            ),
            build_approval_request(
                "appr-secret-low",
                ApprovalSeverity::Low,
                vec![CapabilitySpec::SecretUse {
                    secret_handle: SecretHandleId::new("sec-1").unwrap(),
                    destination_origin: "https://api.example.invalid".to_owned(),
                    operation: "get".to_owned(),
                }],
                SpeculationClass::None,
            ),
            build_approval_request(
                "appr-delegate-low",
                ApprovalSeverity::Medium,
                vec![CapabilitySpec::Delegate {
                    delegatable: Vec::new(),
                    max_depth: 1,
                }],
                SpeculationClass::None,
            ),
        ];

        for req in requests {
            let decision = ctx.request_permission(req).await.unwrap();
            assert!(
                matches!(decision, ApprovalDecision::Denied { .. }),
                "expected Denied when attempting allow_always on ineligible request, got {decision:?}"
            );
        }
        self.all_denied.store(true, Ordering::SeqCst);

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
async fn permission_gate_never_offers_allow_always_for_process_spawn_effectful_secret_or_delegate()
{
    let host = Arc::new(CapabilityGatedPermissionHost {
        all_denied: AtomicBool::new(false),
    });
    let config = RpcServerConfig::default().with_permission_policy(RpcPermissionPolicy {
        block_high_risk_destructive: false,
        scope_for_allow_always: Some(ExecutionContextScope::UserGlobal),
        ..RpcPermissionPolicy::default()
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(Arc::clone(&host), config);

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "check capability gating".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut seen_prompts = 0usize;
    loop {
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(event) => {
                if let RpcEventPayload::PermissionRequest(perm) = event.payload {
                    seen_prompts += 1;
                    assert!(
                        !perm
                            .options
                            .iter()
                            .any(|opt| opt.option_id == "allow_always"),
                        "allow_always must NOT be offered for `{}`",
                        perm.approval_id
                    );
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

    assert_eq!(seen_prompts, 4);
    assert!(host.all_denied.load(Ordering::SeqCst));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Issue 4: Resolved session_id busy tracking & InMemoryRpcHost streaming state
// ============================================================================

struct MultiSessionBlockingHost {
    inner: InMemoryRpcHost,
    release_session_one: Arc<Notify>,
    release_session_two: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for MultiSessionBlockingHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = match params.session_id {
            Some(sid) => sid,
            None => {
                self.inner
                    .session_info(SessionInfoParams { session_id: None }, ctx.clone())
                    .await?
                    .session_id
            }
        };
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnStart(TurnStartEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
            }),
        )
        .await?;
        if sid == SessionId::initial() {
            self.release_session_one.notified().await;
        } else {
            self.release_session_two.notified().await;
        }
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;
        Ok(PromptResult {
            session_id: sid,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }

    async fn session_info(
        &self,
        params: SessionInfoParams,
        ctx: RpcContext,
    ) -> Result<SessionInfoResult, RpcError> {
        self.inner.session_info(params, ctx).await
    }

    async fn session_new(
        &self,
        params: SessionNewParams,
        ctx: RpcContext,
    ) -> Result<SessionNewResult, RpcError> {
        self.inner.session_new(params, ctx).await
    }
}

#[tokio::test]
async fn busy_session_resolves_none_and_explicit_session_ids_without_bypass_or_false_conflict() {
    let release_one = Arc::new(Notify::new());
    let release_two = Arc::new(Notify::new());
    let host = Arc::new(MultiSessionBlockingHost {
        inner: InMemoryRpcHost::new(),
        release_session_one: Arc::clone(&release_one),
        release_session_two: Arc::clone(&release_two),
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    // 1. Start turn with `session_id: None` while SessionId(1) is active.
    let turn_one_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "turn on active session 1".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Event(evt) => {
            assert_eq!(evt.event_name(), "turn.start");
            assert_eq!(evt.session_id, Some(SessionId::initial()));
        }
        other => panic!("expected turn.start for session 1, got {other:?}"),
    }

    // 2. Sending `prompt(session_id: Some(SessionId(1)))` must be rejected as SessionBusy.
    let (collide_explicit, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "bypass attempt".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(!collide_explicit.ok);
    assert_eq!(
        collide_explicit.error.unwrap().code,
        RpcErrorCode::SessionBusy
    );

    // 3. Switch active session via `session.new` -> SessionId(2) while SessionId(1) is still busy.
    let (new_sess, _) = client
        .call("session.new", &SessionNewParams::default())
        .await;
    assert!(new_sess.ok);
    let sid_two: SessionId =
        serde_json::from_value(new_sess.result.unwrap()["session_id"].clone()).unwrap();
    assert_ne!(sid_two, SessionId::initial());

    // 4. `prompt(session_id: None)` targets idle SessionId(2) and must NOT be falsely rejected!
    let turn_two_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "turn on new idle session 2".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    match client.read_frame().await.unwrap() {
        RpcFrame::Event(evt) => {
            assert_eq!(evt.event_name(), "turn.start");
            assert_eq!(evt.session_id, Some(sid_two));
        }
        other => panic!("expected turn.start for session 2, got {other:?}"),
    }

    // 5. Conversely, while SessionId(2) is busy, BOTH explicit `Some(sid_two)` and `None` are busy.
    for target in [Some(sid_two), None] {
        let (busy, _) = client
            .call(
                "prompt",
                &PromptParams {
                    session_id: target,
                    text: "second collide".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: None,
                },
            )
            .await;
        assert!(!busy.ok);
        assert_eq!(busy.error.unwrap().code, RpcErrorCode::SessionBusy);
    }

    // Release both turns cleanly.
    release_one.notify_one();
    release_two.notify_one();
    let mut completed_ids = Vec::new();
    while completed_ids.len() < 2 {
        match client.read_frame().await.unwrap() {
            RpcFrame::Response(resp) => {
                assert!(resp.ok);
                completed_ids.push(resp.id.unwrap());
            }
            RpcFrame::Event(_) => {}
            other @ RpcFrame::Request(_) => {
                panic!("unexpected frame waiting for completions: {other:?}")
            }
        }
    }
    assert!(completed_ids.contains(&turn_one_id));
    assert!(completed_ids.contains(&turn_two_id));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

struct BlockingRetryHost {
    inner: Arc<InMemoryRpcHost>,
    block_retry_entered: Arc<Notify>,
    block_retry_release: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for BlockingRetryHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        self.inner.prompt(params, ctx).await
    }

    async fn retry(&self, params: RetryParams, ctx: RpcContext) -> Result<RetryResult, RpcError> {
        self.block_retry_entered.notify_one();
        self.block_retry_release.notified().await;
        self.inner.retry(params, ctx).await
    }

    async fn session_info(
        &self,
        params: SessionInfoParams,
        ctx: RpcContext,
    ) -> Result<SessionInfoResult, RpcError> {
        self.inner.session_info(params, ctx).await
    }
}

#[tokio::test]
async fn in_memory_host_resets_streaming_on_emit_error_and_serializes_retry() {
    // Use `InMemoryRpcHost` directly via a real server whose outbound channel closes mid-prompt
    // AND via a failing delta-cap emit so `ctx.emit_event(...).await?` returns an `Err` while the
    // server stays open, proving `is_streaming` is NOT leaked.
    let host = Arc::new(InMemoryRpcHost::new());

    // Part A: Force an emit error during `InMemoryRpcHost::prompt` by closing the client reader
    // on a first connection, then verify `session.info` on a second connection sharing `host`
    // sees `is_streaming == false` and accepts a subsequent prompt cleanly.
    {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (client_read, mut client_write) = tokio::io::split(client_io);

        let server = RpcServer::new(Arc::clone(&host));
        let server_handle = tokio::spawn(async move {
            server
                .serve(BufReader::new(server_read), server_write)
                .await
        });

        // Drop client_read immediately so writer fails on first outbound event emit.
        drop(client_read);
        let req = RpcRequest::with_typed_params(
            RpcRequestId::new("fail-emit").unwrap(),
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "will fail during emit".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .unwrap();
        let mut line = serde_json::to_string(&RpcFrame::Request(req)).unwrap();
        line.push('\n');
        drop(client_write.write_all(line.as_bytes()).await);
        drop(client_write.shutdown().await);
        drop(client_write);
        drop(server_handle.await);
    }

    // Re-attach a fresh server to the SAME `InMemoryRpcHost`: `is_streaming` must be false!
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());
    let (info_resp, _) = client
        .call(
            "session.info",
            &SessionInfoParams {
                session_id: Some(SessionId::initial()),
            },
        )
        .await;
    assert!(info_resp.ok);
    assert_eq!(info_resp.result.unwrap()["is_streaming"], false);

    // Subsequent prompt succeeds rather than returning SessionBusy.
    let (ok_prompt, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "recovered prompt".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(ok_prompt.ok);

    // Retry also succeeds and leaves `is_streaming == false`.
    let (ok_retry, _) = client
        .call(
            "retry",
            &RetryParams {
                session_id: Some(SessionId::initial()),
                reason: Some("verify retry".to_owned()),
            },
        )
        .await;
    assert!(ok_retry.ok);
    let (info_after_retry, _) = client
        .call(
            "session.info",
            &SessionInfoParams {
                session_id: Some(SessionId::initial()),
            },
        )
        .await;
    assert_eq!(info_after_retry.result.unwrap()["is_streaming"], false);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();

    // Part B: Verify `InMemoryRpcHost::retry` directly checks `is_streaming` when a prompt is
    // actively in flight on the same host instance.
    let shared_host = Arc::new(InMemoryRpcHost::new());
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let wrapper = Arc::new(BlockingRetryHost {
        inner: Arc::clone(&shared_host),
        block_retry_entered: Arc::clone(&entered),
        block_retry_release: Arc::clone(&release),
    });
    let (mut client_b, server_b) = RpcTestClient::spawn_server(wrapper, RpcServerConfig::default());
    let (seed_prompt, _) = client_b
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "seed".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(seed_prompt.ok);

    // Launch a retry and verify a second concurrent retry is rejected as SessionBusy.
    let retry_id = client_b
        .send_request(
            "retry",
            &RetryParams {
                session_id: Some(SessionId::initial()),
                reason: None,
            },
        )
        .await;
    entered.notified().await;

    let (busy_retry, _) = client_b
        .call(
            "retry",
            &RetryParams {
                session_id: Some(SessionId::initial()),
                reason: None,
            },
        )
        .await;
    assert!(!busy_retry.ok);
    assert_eq!(busy_retry.error.unwrap().code, RpcErrorCode::SessionBusy);

    release.notify_one();
    let (retry_done, _) = client_b.wait_for_response(&retry_id).await;
    assert!(retry_done.ok);

    let _ = client_b.close_input().await;
    server_b.await.unwrap().unwrap();
}

// ============================================================================
// Issue 5: Pending-map Drop guards, writer-close task abort, and task cap
// ============================================================================

struct NoopTransport;

#[async_trait]
impl ReverseRpcTransport for NoopTransport {
    async fn send_reverse_request(&self, _request: RpcRequest) -> Result<(), RpcError> {
        Ok(())
    }
}

struct NoopEventEmitter;

#[async_trait]
impl RpcEventEmitter for NoopEventEmitter {
    async fn emit(
        &self,
        _session_id: Option<SessionId>,
        _payload: RpcEventPayload,
    ) -> Result<(), RpcError> {
        Ok(())
    }
}

#[tokio::test]
async fn cancelled_pending_futures_release_slots_and_allow_immediate_approval_id_reuse() {
    let emitter: Arc<dyn RpcEventEmitter> = Arc::new(NoopEventEmitter);
    let transport: Arc<dyn ReverseRpcTransport> = Arc::new(NoopTransport);
    let tools = Arc::new(HostToolRegistry::new());
    tools
        .register(
            vec![HostToolDefinition {
                name: HostToolName::new("slow").unwrap(),
                description: "slow tool".to_owned(),
                parameters: json!({ "type": "object" }),
                label: None,
                read_only: true,
            }],
            true,
        )
        .unwrap();
    let uris = Arc::new(HostUriRegistry::new());
    let bridge = ReverseRpcBridge::new(
        transport,
        Arc::clone(&emitter),
        tools,
        uris,
        Duration::from_secs(60),
    );
    let gate = Arc::new(RpcPermissionGate::new(
        Arc::clone(&emitter),
        RpcPermissionPolicy {
            timeout: Some(Duration::from_secs(60)),
            ..RpcPermissionPolicy::default()
        },
    ));
    let dialog_broker = DialogBroker::with_timeout(emitter, Duration::from_secs(60));

    // 1. Drop ReverseRpcBridge::invoke_host_tool mid-await.
    let cancel_rev = tokio::time::timeout(
        Duration::from_millis(20),
        bridge.invoke_host_tool(HostToolInvokeParams {
            tool_call_id: LogicalCallId::initial(),
            name: HostToolName::new("slow").unwrap(),
            arguments: json!({}),
        }),
    )
    .await;
    assert!(cancel_rev.is_err());
    assert_eq!(bridge.pending_count(), 0);

    // 2. Drop DialogBroker::request_dialog mid-await.
    let cancel_dlg = tokio::time::timeout(
        Duration::from_millis(20),
        dialog_broker.request_dialog(DialogPrompt {
            session_id: None,
            kind: RpcDialogKind::Confirm,
            title: "confirm".to_owned(),
            message: None,
            options: Vec::new(),
            placeholder: None,
            timeout: None,
        }),
    )
    .await;
    assert!(cancel_dlg.is_err());
    assert_eq!(dialog_broker.pending_count(), 0);

    // 3. Drop RpcPermissionGate::request_approval mid-await and immediately reuse `approval_id`.
    let req = build_approval_request(
        "appr-reusable",
        ApprovalSeverity::Low,
        vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        }],
        SpeculationClass::None,
    );
    let cancel_perm = tokio::time::timeout(
        Duration::from_millis(20),
        gate.request_approval(req.clone()),
    )
    .await;
    assert!(cancel_perm.is_err());
    assert_eq!(gate.pending_count(), 0);

    // Reusing the exact same `approval_id` must succeed rather than failing with duplicate_id.
    let gate_responder = Arc::clone(&gate);
    let responder_task = tokio::spawn(async move {
        while gate_responder.pending_count() == 0 {
            tokio::task::yield_now().await;
        }
        gate_responder
            .respond(
                &RpcApprovalId::new("appr-reusable").unwrap(),
                RpcPermissionOutcome::Selected {
                    option_id: "allow_once".to_owned(),
                },
            )
            .unwrap();
    });
    let reused_decision = gate.request_approval(req).await.unwrap();
    responder_task.await.unwrap();
    assert!(matches!(
        reused_decision,
        ApprovalDecision::ApprovedOnce { .. }
    ));
    assert_eq!(gate.pending_count(), 0);
}

struct DropDetectorGuard {
    dropped: Arc<AtomicBool>,
}

impl Drop for DropDetectorGuard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

struct AbortDetectingHost {
    started: Arc<Notify>,
    task_dropped: Arc<AtomicBool>,
}

#[async_trait]
impl RpcRuntimeHost for AbortDetectingHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let _drop_guard = DropDetectorGuard {
            dropped: Arc::clone(&self.task_dropped),
        };
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnStart(TurnStartEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
            }),
        )
        .await?;
        self.started.notify_one();
        // Wait indefinitely until aborted.
        std::future::pending::<()>().await;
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
async fn writer_close_aborts_in_flight_tasks_instead_of_detaching_them() {
    let started = Arc::new(Notify::new());
    let task_dropped = Arc::new(AtomicBool::new(false));
    let host = Arc::new(AbortDetectingHost {
        started: Arc::clone(&started),
        task_dropped: Arc::clone(&task_dropped),
    });

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (server_read, server_write) = tokio::io::split(server_io);
    let (mut client_read, mut client_write) = tokio::io::split(client_io);

    let server = RpcServer::new(host);
    let server_task = tokio::spawn(async move {
        server
            .serve(BufReader::new(server_read), server_write)
            .await
    });

    let prompt_req = RpcRequest::with_typed_params(
        RpcRequestId::new("abort-me").unwrap(),
        "prompt",
        &PromptParams {
            session_id: Some(SessionId::initial()),
            text: "hang forever".to_owned(),
            attachments: Vec::new(),
            streaming_behavior: None,
        },
    )
    .unwrap();
    let mut line = serde_json::to_string(&RpcFrame::Request(prompt_req)).unwrap();
    line.push('\n');
    client_write.write_all(line.as_bytes()).await.unwrap();
    client_write.flush().await.unwrap();

    // Confirm turn started by reading `turn.start` event.
    let mut reader = BufReader::new(&mut client_read);
    let mut evt_line = String::new();
    reader.read_line(&mut evt_line).await.unwrap();
    assert!(evt_line.contains("turn.start"));

    // Send a ping while closing client_read so the writer task encounters BrokenPipe and closes
    // the outbound channel, triggering `session.wire.closed()` in `RpcServer::serve`.
    drop(reader);
    drop(client_read);
    let ping_req = RpcRequest::with_typed_params(
        RpcRequestId::new("wake-writer").unwrap(),
        "rpc.ping",
        &json!({}),
    )
    .unwrap();
    let mut ping_line = serde_json::to_string(&RpcFrame::Request(ping_req)).unwrap();
    ping_line.push('\n');
    drop(client_write.write_all(ping_line.as_bytes()).await);
    drop(client_write.shutdown().await);
    drop(client_write);

    drop(
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server hung after writer closed with in-flight task")
            .unwrap(),
    );

    assert!(
        task_dropped.load(Ordering::SeqCst),
        "in-flight prompt task was detached/orphaned instead of aborted on writer close"
    );
}

struct BlockingCompactHost {
    in_flight: Arc<AtomicUsize>,
    release: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for BlockingCompactHost {
    async fn compact(
        &self,
        params: CompactParams,
        _ctx: RpcContext,
    ) -> Result<CompactResult, RpcError> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.release.notified().await;
        Ok(CompactResult {
            session_id: params.session_id.unwrap_or_else(SessionId::initial),
            strategy: params.strategy.unwrap_or(CompactionMode::Soft),
            summary: None,
            tokens_before: 10,
            tokens_after: 5,
        })
    }
}

#[tokio::test]
async fn concurrent_rpc_tasks_cap_rejects_excess_spawned_commands_with_limit_exceeded() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Notify::new());
    let host = Arc::new(BlockingCompactHost {
        in_flight: Arc::clone(&in_flight),
        release: Arc::clone(&release),
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let mut queued_ids = Vec::with_capacity(MAX_CONCURRENT_RPC_TASKS);
    for _ in 0..MAX_CONCURRENT_RPC_TASKS {
        let id = client
            .send_request("compact", &CompactParams::default())
            .await;
        queued_ids.push(id);
    }

    // One additional spawned command hits MAX_CONCURRENT_RPC_TASKS immediately.
    let (overflow_resp, _) = client.call("compact", &CompactParams::default()).await;
    assert!(!overflow_resp.ok);
    assert_eq!(
        overflow_resp.error.unwrap().code,
        RpcErrorCode::LimitExceeded
    );

    // Wait until all tasks reach the barrier, then release them all cleanly.
    while in_flight.load(Ordering::SeqCst) < MAX_CONCURRENT_RPC_TASKS {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    let mut answered = 0usize;
    while answered < queued_ids.len() {
        match client.read_frame().await.unwrap() {
            RpcFrame::Response(resp) => {
                assert!(resp.ok);
                answered += 1;
            }
            RpcFrame::Event(_) => {}
            other @ RpcFrame::Request(_) => panic!("unexpected frame: {other:?}"),
        }
    }

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Issue 6: Deterministic oms_sdk::Clock injection (no SystemTime::now)
// ============================================================================

#[tokio::test]
async fn in_memory_host_and_permission_gate_use_injected_oms_sdk_fixed_clock() {
    let fixed_clock = Arc::new(FixedClock::new(1_725_000_000_000));
    let host = Arc::new(InMemoryRpcHost::with_clock(
        Arc::clone(&fixed_clock) as Arc<dyn Clock>
    ));
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    let (listed, _) = client
        .call("session.list", &SessionListParams::default())
        .await;
    assert!(listed.ok);
    assert_eq!(
        listed.result.unwrap()["sessions"][0]["updated_at_unix_ms"],
        1_725_000_000_000_u64
    );

    fixed_clock.advance_ms(5_000);
    let (note_added, _) = client
        .call(
            "notes.add",
            &NotesAddParams {
                session_id: None,
                id: SessionNoteId::new("clock-note").unwrap(),
                body: "deterministic timestamp".to_owned(),
                pinned: false,
            },
        )
        .await;
    assert!(note_added.ok);
    assert_eq!(
        note_added.result.unwrap()["note"]["created_at_unix_ms"],
        1_725_000_005_000_u64
    );

    let (login_resp, _) = client
        .call(
            "auth.login",
            &AuthLoginParams {
                provider: ProviderId::new("openai").unwrap(),
                mode: RpcAuthLoginMode::DeviceCode,
            },
        )
        .await;
    assert!(login_resp.ok);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();

    // Verify RpcPermissionGate::with_clock stamps decisions with FixedClock.
    let gate = RpcPermissionGate::with_clock(
        Arc::new(NoopEventEmitter),
        RpcPermissionPolicy::default(),
        fixed_clock,
    );
    let critical = build_approval_request(
        "appr-fixed-clock",
        ApprovalSeverity::Critical,
        vec![CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace-root").unwrap(),
            subpath: None,
            constraints: FsConstraints::default(),
        }],
        SpeculationClass::None,
    );
    let decision = gate.request_approval(critical).await.unwrap();
    assert!(matches!(
        decision,
        ApprovalDecision::Denied {
            hard_denial: true,
            decided_at_unix_ms: 1_725_000_005_000,
            ..
        }
    ));
}

// ============================================================================
// Issue 7: Transactional host_tool / uri registry updates on hook failure
// ============================================================================

struct FailingHookHost {
    fail_tools_hook: AtomicBool,
    fail_uris_hook: AtomicBool,
    observed_tools: Mutex<Vec<Vec<HostToolName>>>,
    observed_schemes: Mutex<Vec<Vec<HostUriScheme>>>,
}

impl FailingHookHost {
    fn new() -> Self {
        Self {
            fail_tools_hook: AtomicBool::new(false),
            fail_uris_hook: AtomicBool::new(false),
            observed_tools: Mutex::new(Vec::new()),
            observed_schemes: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RpcRuntimeHost for FailingHookHost {
    fn capabilities(&self) -> RpcServerCapabilities {
        RpcServerCapabilities {
            host_tools: true,
            host_uris: true,
            ..RpcServerCapabilities::default()
        }
    }

    async fn on_host_tools_changed(
        &self,
        tools: Vec<HostToolDefinition>,
        _ctx: RpcContext,
    ) -> Result<(), RpcError> {
        self.observed_tools
            .lock()
            .unwrap()
            .push(tools.into_iter().map(|tool| tool.name).collect());
        if self.fail_tools_hook.load(Ordering::SeqCst) {
            return Err(RpcError::internal("simulated tool catalog refresh failure"));
        }
        Ok(())
    }

    async fn on_host_uri_schemes_changed(
        &self,
        schemes: Vec<HostUriSchemeDefinition>,
        _ctx: RpcContext,
    ) -> Result<(), RpcError> {
        self.observed_schemes
            .lock()
            .unwrap()
            .push(schemes.into_iter().map(|entry| entry.scheme).collect());
        if self.fail_uris_hook.load(Ordering::SeqCst) {
            return Err(RpcError::internal("simulated URI scheme refresh failure"));
        }
        Ok(())
    }
}

#[tokio::test]
async fn host_tool_and_uri_registry_do_not_diverge_when_change_hooks_fail() {
    let host = Arc::new(FailingHookHost::new());
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

    let tool_alpha = HostToolName::new("alpha").unwrap();
    let tool_beta = HostToolName::new("beta").unwrap();
    let scheme_a = HostUriScheme::new("customa").unwrap();
    let scheme_b = HostUriScheme::new("customb").unwrap();

    // Register initial tool & scheme successfully.
    let (reg_tool, _) = client
        .call(
            "host_tool.register",
            &HostToolRegisterParams {
                tools: vec![HostToolDefinition {
                    name: tool_alpha.clone(),
                    description: "alpha tool".to_owned(),
                    parameters: json!({ "type": "object" }),
                    label: None,
                    read_only: true,
                }],
                replace: true,
            },
        )
        .await;
    assert!(reg_tool.ok);

    let (reg_uri, _) = client
        .call(
            "uri.register",
            &HostUriRegisterParams {
                schemes: vec![HostUriSchemeDefinition {
                    scheme: scheme_a.clone(),
                    description: Some("scheme a".to_owned()),
                    writable: false,
                    immutable: true,
                }],
                replace: true,
            },
        )
        .await;
    assert!(reg_uri.ok);

    // Enable hook failure for both tools and URIs.
    host.fail_tools_hook.store(true, Ordering::SeqCst);
    host.fail_uris_hook.store(true, Ordering::SeqCst);

    // Failing register must NOT mutate registry.
    let (failed_reg_tool, _) = client
        .call(
            "host_tool.register",
            &HostToolRegisterParams {
                tools: vec![HostToolDefinition {
                    name: tool_beta,
                    description: "beta tool".to_owned(),
                    parameters: json!({ "type": "object" }),
                    label: None,
                    read_only: true,
                }],
                replace: false,
            },
        )
        .await;
    assert!(!failed_reg_tool.ok);
    let (tools_after_failed_reg, _) = client.call("host_tool.list", &json!({})).await;
    let listed_tools = tools_after_failed_reg.result.unwrap()["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(listed_tools.len(), 1);
    assert_eq!(listed_tools[0]["name"], "alpha");

    // Failing unregister must NOT remove `alpha`.
    let (failed_unreg_tool, _) = client
        .call(
            "host_tool.unregister",
            &HostToolUnregisterParams {
                names: vec![tool_alpha],
            },
        )
        .await;
    assert!(!failed_unreg_tool.ok);
    let (tools_after_failed_unreg, _) = client.call("host_tool.list", &json!({})).await;
    assert_eq!(
        tools_after_failed_unreg.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Failing URI register & unregister must NOT mutate URI registry.
    let (failed_reg_uri, _) = client
        .call(
            "uri.register",
            &HostUriRegisterParams {
                schemes: vec![HostUriSchemeDefinition {
                    scheme: scheme_b,
                    description: None,
                    writable: true,
                    immutable: false,
                }],
                replace: false,
            },
        )
        .await;
    assert!(!failed_reg_uri.ok);
    let (uris_after_failed_reg, _) = client.call("uri.list", &json!({})).await;
    let listed_uris = uris_after_failed_reg.result.unwrap()["schemes"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(listed_uris.len(), 1);
    assert_eq!(listed_uris[0]["scheme"], "customa");

    let (failed_unreg_uri, _) = client
        .call(
            "uri.unregister",
            &HostUriUnregisterParams {
                schemes: vec![scheme_a],
            },
        )
        .await;
    assert!(!failed_unreg_uri.ok);
    let (uris_after_failed_unreg, _) = client.call("uri.list", &json!({})).await;
    assert_eq!(
        uris_after_failed_unreg.result.unwrap()["schemes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Issue 8: HTML escaping & post-redaction byte_len in session.export
// ============================================================================

#[tokio::test]
async fn session_export_escapes_html_and_reports_exact_post_redaction_byte_len() {
    let redactor = RpcSecretRedactor::empty();
    redactor
        .protect_literal("export-literal", "my-custom&<secret>-literal-42")
        .unwrap();
    let config = RpcServerConfig::default().with_redactor(redactor);
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    let (prompt_resp, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: None,
                text: r#"<script>alert("xss")</script> & 'q' sk-live-exportsecret0123456789 {"access_token":"raw-export-token"} my-custom&<secret>-literal-42"#
                    .to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(prompt_resp.ok);

    for format in [
        SessionExportFormat::Html,
        SessionExportFormat::Markdown,
        SessionExportFormat::Json,
    ] {
        let (exported, _) = client
            .call(
                "session.export",
                &SessionExportParams {
                    session_id: None,
                    format,
                },
            )
            .await;
        assert!(exported.ok);
        let result = exported.result.unwrap();
        let content = result["content"].as_str().unwrap();
        let byte_len = usize::try_from(result["byte_len"].as_u64().unwrap()).unwrap();

        assert_eq!(
            byte_len,
            content.len(),
            "byte_len must match post-redaction wire content length for {format:?}"
        );
        for forbidden in [
            "sk-live-exportsecret0123456789",
            "raw-export-token",
            "my-custom&<secret>-literal-42",
        ] {
            assert!(
                !content.contains(forbidden),
                "secret `{forbidden}` leaked in {format:?} export: {content}"
            );
        }
        assert!(content.contains(RPC_REDACTION_SENTINEL));

        if format == SessionExportFormat::Html {
            assert!(
                !content.contains("<script>"),
                "unescaped HTML tag in export: {content}"
            );
            assert!(content.contains("&lt;script&gt;"));
            assert!(content.contains("&quot;xss&quot;"));
            assert!(content.contains("&amp;"));
            assert!(content.contains("&#39;q&#39;"));
        }
    }

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Wire redaction for config.set responses across types and custom hosts
// ============================================================================

struct EchoConfigHost;

#[async_trait]
impl RpcRuntimeHost for EchoConfigHost {
    async fn config_set(
        &self,
        params: ConfigSetParams,
        _ctx: RpcContext,
    ) -> Result<ConfigSetResult, RpcError> {
        Ok(ConfigSetResult {
            key: params.key,
            value: params.value,
        })
    }
}

#[tokio::test]
async fn config_set_responses_redact_sensitive_values_across_types_and_custom_hosts() {
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::new(EchoConfigHost), RpcServerConfig::default());

    let sensitive_cases = [
        ("db.password", json!("hunter2"), "hunter2"),
        ("db.password", json!(12_345_678), "12345678"),
        ("db.password", json!(true), "\"value\":true"),
        ("db.password", json!(false), "false"),
        (
            "oauth.token",
            json!(["array-raw-secret"]),
            "array-raw-secret",
        ),
        (
            "service.api_key",
            json!({ "value": "nested-raw-secret" }),
            "nested-raw-secret",
        ),
        (
            "oauth.accessToken",
            json!("camel-access-raw"),
            "camel-access-raw",
        ),
        (
            "dbPassword",
            json!("compound-camel-raw"),
            "compound-camel-raw",
        ),
    ];

    for (key, value, forbidden) in sensitive_cases {
        let req_id = client
            .send_request(
                "config.set",
                &ConfigSetParams {
                    key: key.to_owned(),
                    value,
                },
            )
            .await;
        let raw_line = client.read_raw_line().await.unwrap();
        assert!(
            !raw_line.contains(forbidden),
            "sensitive value `{forbidden}` leaked in config.set wire response for `{key}`: {raw_line}"
        );
        match serde_json::from_str::<RpcFrame>(raw_line.trim()).unwrap() {
            RpcFrame::Response(resp) => {
                assert_eq!(resp.id.as_ref(), Some(&req_id));
                assert!(resp.ok);
                assert_eq!(resp.result.unwrap()["value"], RPC_REDACTION_SENTINEL);
            }
            other => panic!("expected config.set response, got {other:?}"),
        }
    }

    // Explicit null on a sensitive key remains null, and non-sensitive values remain intact
    // while still scrubbing nested sensitive fields inside non-sensitive objects.
    let (null_resp, _) = client
        .call(
            "config.set",
            &ConfigSetParams {
                key: "db.password".to_owned(),
                value: serde_json::Value::Null,
            },
        )
        .await;
    assert!(null_resp.ok);
    assert_eq!(null_resp.result.unwrap()["value"], serde_json::Value::Null);

    let (safe_resp, _) = client
        .call(
            "config.set",
            &ConfigSetParams {
                key: "ui.settings".to_owned(),
                value: json!({
                    "theme": "dark",
                    "refreshToken": "nested-refresh-raw",
                    "estimatedTokens": 128
                }),
            },
        )
        .await;
    assert!(safe_resp.ok);
    let safe_val = &safe_resp.result.unwrap()["value"];
    assert_eq!(safe_val["theme"], "dark");
    assert_eq!(safe_val["refreshToken"], RPC_REDACTION_SENTINEL);
    assert_eq!(safe_val["estimatedTokens"], 128);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Delta stream cleanup on failed or panicking turns and split-secret safety
// ============================================================================

struct FailingDeltaTurnHost {
    next_turn: AtomicUsize,
}

#[async_trait]
impl RpcRuntimeHost for FailingDeltaTurnHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let turn_num = u64::try_from(self.next_turn.fetch_add(1, Ordering::SeqCst) + 1).unwrap();
        let turn_id = TurnId::new(turn_num);
        let run_id = RunId::new(turn_num);
        let event_session = if params.text == "emit-without-session" {
            None
        } else {
            Some(params.session_id.unwrap_or_else(SessionId::initial))
        };

        ctx.emit_event(
            event_session,
            RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                run_id,
                turn_id,
                delta: format!("plan-{turn_num}"),
            }),
        )
        .await?;
        ctx.emit_event(
            event_session,
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: format!("part-{turn_num}"),
            }),
        )
        .await?;

        match params.text.as_str() {
            "fail-timeout" | "emit-without-session" => Err(RpcError::timeout("turn timed out")),
            "fail-callback" => Err(RpcError::host_callback_failed("callback failed")),
            "fail-cancelled" => Err(RpcError::cancelled("turn cancelled")),
            "fail-panic" => panic!("simulated turn panic after partial delta"),
            _ => {
                ctx.emit_event(
                    event_session,
                    RpcEventPayload::TurnEnd(TurnEndEvent {
                        run_id,
                        turn_id,
                        finish_reason: ProviderFinishReason::Stop,
                    }),
                )
                .await?;
                Ok(PromptResult {
                    session_id: params.session_id.unwrap_or_else(SessionId::initial),
                    run_id,
                    turn_id,
                    finish_reason: Some(ProviderFinishReason::Stop),
                    queued: false,
                })
            }
        }
    }

    async fn retry(&self, params: RetryParams, ctx: RpcContext) -> Result<RetryResult, RpcError> {
        let turn_num = u64::try_from(self.next_turn.fetch_add(1, Ordering::SeqCst) + 1).unwrap();
        let turn_id = TurnId::new(turn_num);
        let run_id = RunId::new(turn_num);
        let sid = params.session_id.unwrap_or_else(SessionId::initial);

        ctx.emit_event(
            Some(sid),
            RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                run_id,
                turn_id,
                delta: format!("retry-plan-{turn_num}"),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id,
                delta: format!("retry-part-{turn_num}"),
            }),
        )
        .await?;

        assert!(
            params.reason.as_deref() != Some("panic"),
            "simulated retry panic after partial delta"
        );
        Err(RpcError::cancelled("retry aborted before turn.end"))
    }
}

#[tokio::test]
async fn failed_and_panicking_turns_flush_and_evict_delta_streams_without_exhausting_capacity() {
    let redactor = RpcSecretRedactor::empty();
    // Long registered literal keeps short delta chunks held back until explicit flush.
    redactor
        .protect_literal("stream-secret", "super-secret-streaming-literal-99999")
        .unwrap();
    let config = RpcServerConfig::default().with_redactor(redactor);
    let host = Arc::new(FailingDeltaTurnHost {
        next_turn: AtomicUsize::new(0),
    });
    let (mut client, server_task) = RpcTestClient::spawn_server(host, config);

    let failure_modes = [
        ("fail-timeout", RpcErrorCode::Timeout),
        ("fail-callback", RpcErrorCode::HostCallbackFailed),
        ("fail-cancelled", RpcErrorCode::Cancelled),
        ("fail-panic", RpcErrorCode::InternalError),
        ("emit-without-session", RpcErrorCode::Timeout),
    ];

    // Exceed MAX_ACTIVE_DELTA_STREAMS (emitting both thinking.delta and text.delta per turn
    // would allocate >520 delta streams if entries leaked on abnormal turn termination).
    let total_failed_turns = MAX_ACTIVE_DELTA_STREAMS + 12;
    for iteration in 0..total_failed_turns {
        if iteration % 7 == 0 {
            let panic_retry = iteration % 14 == 0;
            let (resp, events) = client
                .call(
                    "retry",
                    &RetryParams {
                        session_id: Some(SessionId::initial()),
                        reason: panic_retry.then(|| "panic".to_owned()),
                    },
                )
                .await;
            assert!(!resp.ok);
            let expected_code = if panic_retry {
                RpcErrorCode::InternalError
            } else {
                RpcErrorCode::Cancelled
            };
            assert_eq!(resp.error.unwrap().code, expected_code);
            // Trailing non-secret deltas must flush BEFORE the terminal error response.
            assert!(
                events
                    .iter()
                    .any(|evt| evt.event_name() == "thinking.delta"),
                "expected flushed thinking.delta before retry error response on iteration {iteration}"
            );
            assert!(
                events.iter().any(|evt| evt.event_name() == "text.delta"),
                "expected flushed text.delta before retry error response on iteration {iteration}"
            );
        } else {
            let (mode, expected_code) = failure_modes[iteration % failure_modes.len()];
            let (resp, events) = client
                .call(
                    "prompt",
                    &PromptParams {
                        session_id: Some(SessionId::initial()),
                        text: mode.to_owned(),
                        attachments: Vec::new(),
                        streaming_behavior: None,
                    },
                )
                .await;
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, expected_code);
            assert!(
                events
                    .iter()
                    .any(|evt| evt.event_name() == "thinking.delta"),
                "expected flushed thinking.delta before prompt error response for `{mode}`"
            );
            assert!(
                events.iter().any(|evt| evt.event_name() == "text.delta"),
                "expected flushed text.delta before prompt error response for `{mode}`"
            );
        }
    }

    // A healthy turn after >MAX_ACTIVE_DELTA_STREAMS failed turns must NOT hit LimitExceeded.
    let (ok_resp, ok_events) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "succeed-after-failures".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(ok_resp.ok, "subsequent turn failed: {ok_resp:?}");
    assert!(ok_events.iter().any(|evt| evt.event_name() == "text.delta"));
    assert!(ok_events.iter().any(|evt| evt.event_name() == "turn.end"));

    // Clean EOF must NOT emit any stale late delta events from earlier failed turns.
    let trailing = client.close_input().await;
    assert!(
        trailing.is_empty(),
        "unexpected late frames emitted at EOF: {trailing:?}"
    );
    server_task.await.unwrap().unwrap();
}

struct SplitSecretStreamingHost {
    first_chunk_sent: Arc<Notify>,
    release_second_chunk: Arc<Notify>,
}

#[async_trait]
impl RpcRuntimeHost for SplitSecretStreamingHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        if params.streaming_behavior.is_some() {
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
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id: TurnId::initial(),
                delta: "token=split-secret-".to_owned(),
            }),
        )
        .await?;
        self.first_chunk_sent.notify_one();
        self.release_second_chunk.notified().await;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TextDelta(TextDeltaEvent {
                turn_id: TurnId::initial(),
                delta: "across-followup-99!".to_owned(),
            }),
        )
        .await?;
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::TurnEnd(TurnEndEvent {
                run_id: RunId::initial(),
                turn_id: TurnId::initial(),
                finish_reason: ProviderFinishReason::Stop,
            }),
        )
        .await?;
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
async fn concurrent_streaming_prompt_does_not_flush_active_turn_split_secret_holdback() {
    let redactor = RpcSecretRedactor::empty();
    redactor
        .protect_literal("split-literal", "split-secret-across-followup-99")
        .unwrap();
    let first_chunk_sent = Arc::new(Notify::new());
    let release_second_chunk = Arc::new(Notify::new());
    let host = Arc::new(SplitSecretStreamingHost {
        first_chunk_sent: Arc::clone(&first_chunk_sent),
        release_second_chunk: Arc::clone(&release_second_chunk),
    });
    let (mut client, server_task) =
        RpcTestClient::spawn_server(host, RpcServerConfig::default().with_redactor(redactor));

    let active_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "stream split secret".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    first_chunk_sent.notified().await;

    // Submit a FollowUp prompt while the active turn is holding back the first half of the secret.
    let follow_up_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "queued follow-up".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: Some(StreamingBehavior::FollowUp),
            },
        )
        .await;
    let mut wire_lines = Vec::new();
    loop {
        let raw = client.read_raw_line().await.unwrap();
        let frame: RpcFrame = serde_json::from_str(raw.trim()).unwrap();
        wire_lines.push(raw);
        if matches!(frame, RpcFrame::Response(ref resp) if resp.id.as_ref() == Some(&follow_up_id))
        {
            break;
        }
    }

    // Release chunk 2 and drain through active turn completion.
    release_second_chunk.notify_one();
    loop {
        let raw = client.read_raw_line().await.unwrap();
        let frame: RpcFrame = serde_json::from_str(raw.trim()).unwrap();
        wire_lines.push(raw);
        if matches!(frame, RpcFrame::Response(ref resp) if resp.id.as_ref() == Some(&active_id)) {
            break;
        }
    }

    let combined_wire = wire_lines.join("");
    assert!(
        !combined_wire.contains("split-secret-across-followup-99"),
        "split secret leaked across concurrent follow_up prompt:\n{combined_wire}"
    );
    assert!(
        !combined_wire.contains("split-secret-"),
        "held-back secret prefix was prematurely flushed during follow_up:\n{combined_wire}"
    );
    assert!(combined_wire.contains(RPC_REDACTION_SENTINEL));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Oversized permission.request / dialog.request fail-closed without stalling
// ============================================================================

struct OversizedPromptHost {
    permission_denied_fast: AtomicBool,
    dialog_failed_fast: AtomicBool,
}

#[async_trait]
impl RpcRuntimeHost for OversizedPromptHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let mut req = build_approval_request(
            "appr-too-large",
            ApprovalSeverity::Low,
            vec![CapabilitySpec::FsRead {
                root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                subpath: None,
                constraints: FsConstraints::default(),
            }],
            SpeculationClass::None,
        );
        req.summary = "s".repeat(MIN_ALLOWED_RPC_LINE_BYTES * 2);

        let decision = tokio::time::timeout(Duration::from_secs(2), ctx.request_permission(req))
            .await
            .expect("oversized permission.request stalled waiting for timeout")
            .unwrap();
        assert!(matches!(
            decision,
            ApprovalDecision::Denied {
                hard_denial: false,
                ..
            }
        ));
        assert_eq!(ctx.permission_gate().pending_count(), 0);
        self.permission_denied_fast.store(true, Ordering::SeqCst);

        let dialog_err = tokio::time::timeout(
            Duration::from_secs(2),
            ctx.request_dialog(DialogPrompt {
                session_id: params.session_id,
                kind: RpcDialogKind::Input,
                title: "t".repeat(MIN_ALLOWED_RPC_LINE_BYTES * 2),
                message: Some("oversized dialog".to_owned()),
                options: Vec::new(),
                placeholder: None,
                timeout: None,
            }),
        )
        .await
        .expect("oversized dialog.request stalled waiting for timeout")
        .unwrap_err();
        assert_eq!(dialog_err.code(), RpcErrorCode::FrameTooLarge);
        self.dialog_failed_fast.store(true, Ordering::SeqCst);

        Ok(PromptResult {
            session_id: params.session_id.unwrap_or_else(SessionId::initial),
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }
}

#[tokio::test]
async fn oversized_permission_and_dialog_requests_fail_closed_immediately_without_timeout_stall() {
    let host = Arc::new(OversizedPromptHost {
        permission_denied_fast: AtomicBool::new(false),
        dialog_failed_fast: AtomicBool::new(false),
    });
    // Retain full 30s approval timeout and 60s dialog timeout to prove neither gate stalls.
    let config = RpcServerConfig::default()
        .with_max_line_bytes(MIN_ALLOWED_RPC_LINE_BYTES)
        .unwrap();
    let (mut client, server_task) = RpcTestClient::spawn_server(Arc::clone(&host), config);

    let (resp, events) = tokio::time::timeout(
        Duration::from_secs(3),
        client.call(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "trigger oversized prompts".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        ),
    )
    .await
    .expect("prompt stalled on oversized permission.request or dialog.request");
    assert!(resp.ok);
    assert!(host.permission_denied_fast.load(Ordering::SeqCst));
    assert!(host.dialog_failed_fast.load(Ordering::SeqCst));

    let frame_too_large_events = events
        .iter()
        .filter(|evt| {
            matches!(
                evt.payload,
                RpcEventPayload::Error(ref err) if err.code == RpcErrorCode::FrameTooLarge
            )
        })
        .count();
    assert_eq!(frame_too_large_events, 2);
    assert!(
        !events
            .iter()
            .any(|evt| matches!(evt.event_name(), "permission.request" | "dialog.request"))
    );

    let (pong, _) = client.call("rpc.ping", &json!({})).await;
    assert!(pong.ok);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// TurnSlot busy serialization across streaming_behavior handoff race
// ============================================================================

struct StreamingRaceHost {
    first_release: Arc<Notify>,
    second_entered: Arc<Notify>,
    second_release: Arc<Notify>,
    unexpected_concurrent_calls: AtomicUsize,
    second_active: AtomicBool,
}

#[async_trait]
impl RpcRuntimeHost for StreamingRaceHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        match params.text.as_str() {
            "first-turn" => {
                ctx.emit_event(
                    Some(sid),
                    RpcEventPayload::TurnStart(TurnStartEvent {
                        run_id: RunId::new(1),
                        turn_id: TurnId::new(1),
                    }),
                )
                .await?;
                self.first_release.notified().await;
                ctx.emit_event(
                    Some(sid),
                    RpcEventPayload::TurnEnd(TurnEndEvent {
                        run_id: RunId::new(1),
                        turn_id: TurnId::new(1),
                        finish_reason: ProviderFinishReason::Stop,
                    }),
                )
                .await?;
                Ok(PromptResult {
                    session_id: sid,
                    run_id: RunId::new(1),
                    turn_id: TurnId::new(1),
                    finish_reason: Some(ProviderFinishReason::Stop),
                    queued: false,
                })
            }
            "second-streaming-turn" => {
                self.second_active.store(true, Ordering::SeqCst);
                self.second_entered.notify_one();
                self.second_release.notified().await;
                self.second_active.store(false, Ordering::SeqCst);
                Ok(PromptResult {
                    session_id: sid,
                    run_id: RunId::new(2),
                    turn_id: TurnId::new(2),
                    finish_reason: Some(ProviderFinishReason::Stop),
                    queued: false,
                })
            }
            _ => {
                if self.second_active.load(Ordering::SeqCst) {
                    self.unexpected_concurrent_calls
                        .fetch_add(1, Ordering::SeqCst);
                }
                Ok(PromptResult {
                    session_id: sid,
                    run_id: RunId::new(3),
                    turn_id: TurnId::new(3),
                    finish_reason: Some(ProviderFinishReason::Stop),
                    queued: false,
                })
            }
        }
    }

    async fn retry(&self, params: RetryParams, _ctx: RpcContext) -> Result<RetryResult, RpcError> {
        if self.second_active.load(Ordering::SeqCst) {
            self.unexpected_concurrent_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        Ok(RetryResult {
            session_id: params.session_id.unwrap_or_else(SessionId::initial),
            run_id: RunId::new(4),
            turn_id: TurnId::new(4),
            attempt: 1,
        })
    }
}

#[tokio::test]
async fn streaming_behavior_prompt_preserves_session_busy_when_active_turn_finishes_first() {
    for behavior in [StreamingBehavior::FollowUp, StreamingBehavior::Steer] {
        let first_release = Arc::new(Notify::new());
        let second_entered = Arc::new(Notify::new());
        let second_release = Arc::new(Notify::new());
        let host = Arc::new(StreamingRaceHost {
            first_release: Arc::clone(&first_release),
            second_entered: Arc::clone(&second_entered),
            second_release: Arc::clone(&second_release),
            unexpected_concurrent_calls: AtomicUsize::new(0),
            second_active: AtomicBool::new(false),
        });
        let (mut client, server_task) =
            RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

        // Start first turn and confirm it is active.
        let first_id = client
            .send_request(
                "prompt",
                &PromptParams {
                    session_id: Some(SessionId::initial()),
                    text: "first-turn".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: None,
                },
            )
            .await;
        match client.read_frame().await.unwrap() {
            RpcFrame::Event(evt) => assert_eq!(evt.event_name(), "turn.start"),
            other => panic!("expected turn.start, got {other:?}"),
        }

        // Send a FollowUp/Steer prompt while the first turn is still active.
        let second_id = client
            .send_request(
                "prompt",
                &PromptParams {
                    session_id: Some(SessionId::initial()),
                    text: "second-streaming-turn".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: Some(behavior),
                },
            )
            .await;
        second_entered.notified().await;

        // Finish the first turn and await its response so its TurnSlotGuard has already dropped.
        first_release.notify_one();
        let (first_done, _) = client.wait_for_response(&first_id).await;
        assert!(first_done.ok);

        // While the second task is still executing its full turn, an untagged prompt AND a retry
        // must both be rejected with SessionBusy by RpcServer.
        let (third_prompt, _) = client
            .call(
                "prompt",
                &PromptParams {
                    session_id: Some(SessionId::initial()),
                    text: "bypass-attempt".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: None,
                },
            )
            .await;
        assert!(!third_prompt.ok);
        assert_eq!(third_prompt.error.unwrap().code, RpcErrorCode::SessionBusy);

        let (busy_retry, _) = client
            .call(
                "retry",
                &RetryParams {
                    session_id: Some(SessionId::initial()),
                    reason: None,
                },
            )
            .await;
        assert!(!busy_retry.ok);
        assert_eq!(busy_retry.error.unwrap().code, RpcErrorCode::SessionBusy);
        assert_eq!(host.unexpected_concurrent_calls.load(Ordering::SeqCst), 0);

        // Release the second turn and verify the session becomes idle afterward.
        second_release.notify_one();
        let (second_done, _) = client.wait_for_response(&second_id).await;
        assert!(second_done.ok);

        let (after_idle, _) = client
            .call(
                "prompt",
                &PromptParams {
                    session_id: Some(SessionId::initial()),
                    text: "idle-turn".to_owned(),
                    attachments: Vec::new(),
                    streaming_behavior: None,
                },
            )
            .await;
        assert!(after_idle.ok);

        let _ = client.close_input().await;
        server_task.await.unwrap().unwrap();
    }
}

// ============================================================================
// CamelCase host tool event redaction & session.branch entry validation
// ============================================================================

struct CamelCaseEventHost;

#[async_trait]
impl RpcRuntimeHost for CamelCaseEventHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        ctx.emit_event(
            Some(sid),
            RpcEventPayload::SubagentEvent(SubagentEvent {
                subagent_id: SubagentId::new("sub-camel").unwrap(),
                kind: SubagentEventKind::Progress,
                summary: r#"{"accessToken":"sum-access","refreshToken":"sum-refresh"}"#.to_owned(),
                payload: Some(json!({
                    "accessToken": "evt-access-raw",
                    "refreshToken": "evt-refresh-raw",
                    "clientSecret": "evt-client-raw",
                    "privateKey": "evt-priv-raw",
                    "secretKey": "evt-secret-raw",
                    "bearerToken": "evt-bearer-raw",
                    "authToken": "evt-auth-raw",
                    "sessionToken": "evt-session-raw",
                    "secretHandle": "sec-openai-1",
                    "estimatedTokens": 77
                })),
            }),
        )
        .await?;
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
async fn camel_case_secret_keys_in_events_are_redacted_while_safe_metadata_persists() {
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::new(CamelCaseEventHost), RpcServerConfig::default());

    let req_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "emit camelCase secrets".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut wire_lines = Vec::new();
    let mut subagent_payload = None;
    loop {
        let line = client.read_raw_line().await.unwrap();
        let frame: RpcFrame = serde_json::from_str(line.trim()).unwrap();
        wire_lines.push(line);
        match frame {
            RpcFrame::Event(event) => {
                if let RpcEventPayload::SubagentEvent(sub) = event.payload {
                    subagent_payload = sub.payload;
                }
            }
            RpcFrame::Response(resp) if resp.id.as_ref() == Some(&req_id) => {
                assert!(resp.ok);
                break;
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    let wire = wire_lines.join("");
    for forbidden in [
        "sum-access",
        "sum-refresh",
        "evt-access-raw",
        "evt-refresh-raw",
        "evt-client-raw",
        "evt-priv-raw",
        "evt-secret-raw",
        "evt-bearer-raw",
        "evt-auth-raw",
        "evt-session-raw",
    ] {
        assert!(
            !wire.contains(forbidden),
            "camelCase secret `{forbidden}` leaked on wire:\n{wire}"
        );
    }
    let payload = subagent_payload.expect("expected subagent.event payload");
    assert_eq!(payload["secretHandle"], "sec-openai-1");
    assert_eq!(payload["estimatedTokens"], 77);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn session_branch_rejects_nonexistent_from_entry_id_without_mutating_state() {
    let host = Arc::new(InMemoryRpcHost::new());
    let (mut client, server_task) = RpcTestClient::spawn_server(host, RpcServerConfig::default());

    // Branching with a nonexistent entry ID on an empty session must fail with NotFound
    // and leave branch_id, lease_epoch, label, and active_entry_id intact.
    let (info_before_empty, _) = client
        .call("session.info", &SessionInfoParams::default())
        .await;
    let before_empty = info_before_empty.result.unwrap();

    let (missing_empty, _) = client
        .call(
            "session.branch",
            &SessionBranchParams {
                session_id: None,
                from_entry_id: Some(1),
                label: Some("should-not-apply".to_owned()),
            },
        )
        .await;
    assert!(!missing_empty.ok);
    assert_eq!(missing_empty.error.unwrap().code, RpcErrorCode::NotFound);

    let (info_after_empty, _) = client
        .call("session.info", &SessionInfoParams::default())
        .await;
    assert_eq!(info_after_empty.result.unwrap(), before_empty);

    // Populate session entries via a prompt, then reject a nonexistent from_entry_id.
    let (prompt_resp, _) = client
        .call(
            "prompt",
            &PromptParams {
                session_id: None,
                text: "seed entries".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    assert!(prompt_resp.ok);

    let (info_before, _) = client
        .call("session.info", &SessionInfoParams::default())
        .await;
    let before = info_before.result.unwrap();
    let (tree_before, _) = client
        .call("session.tree", &SessionTreeParams::default())
        .await;
    let active_entry_before = tree_before.result.unwrap()["active_entry_id"].clone();

    let (missing_populated, _) = client
        .call(
            "session.branch",
            &SessionBranchParams {
                session_id: None,
                from_entry_id: Some(999),
                label: Some("bad-branch".to_owned()),
            },
        )
        .await;
    assert!(!missing_populated.ok);
    assert_eq!(
        missing_populated.error.unwrap().code,
        RpcErrorCode::NotFound
    );

    let (info_after, _) = client
        .call("session.info", &SessionInfoParams::default())
        .await;
    assert_eq!(info_after.result.unwrap(), before);
    let (tree_after, _) = client
        .call("session.tree", &SessionTreeParams::default())
        .await;
    assert_eq!(
        tree_after.result.unwrap()["active_entry_id"],
        active_entry_before
    );

    // Valid `from_entry_id` succeeds and receives the expected next BranchId (2, not skipped).
    let (valid_branch, _) = client
        .call(
            "session.branch",
            &SessionBranchParams {
                session_id: None,
                from_entry_id: Some(1),
                label: Some("valid-branch".to_owned()),
            },
        )
        .await;
    assert!(valid_branch.ok);
    let branch_res = valid_branch.result.unwrap();
    assert_eq!(branch_res["branch_id"], json!(BranchId::new(2)));
    assert_eq!(branch_res["parent_branch_id"], json!(BranchId::initial()));

    let (tree_branched, _) = client
        .call("session.tree", &SessionTreeParams::default())
        .await;
    assert_eq!(tree_branched.result.unwrap()["active_entry_id"], json!(1));

    // Omitting `from_entry_id` continues branching from the active leaf cleanly.
    let (leaf_branch, _) = client
        .call(
            "session.branch",
            &SessionBranchParams {
                session_id: None,
                from_entry_id: None,
                label: Some("leaf-branch".to_owned()),
            },
        )
        .await;
    assert!(leaf_branch.ok);
    assert_eq!(
        leaf_branch.result.unwrap()["branch_id"],
        json!(BranchId::new(3))
    );

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Streaming pattern & cross-line PEM redaction with default (0-literal) redactor
// ============================================================================

struct ChunkSplitPatternHost;

#[async_trait]
impl RpcRuntimeHost for ChunkSplitPatternHost {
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

        let text_chunks = [
            "key1: -----BEG",
            "IN RSA PRIVATE KEY-----\n",
            "MIIEFAKEBODYLINE1234567890\n",
            "SECONDLINE_SECRET_PEM_BYTES\n",
            "-----END RSA PRI",
            "VATE KEY-----\n",
            "hdr: Authorization: Bea",
            "rer eyJhbGciOiJIUzI1NiJ9.payload_secret.sig_value\n",
            "api: sk-pr",
            "oj-0123456789abcdef99\n",
            "db: postgres://admin:SuperSecretPass99",
            "@db.internal:5432/prod ",
            r#"json: {"dbPass"#,
            r#"word":"InlineCamelSecret77","oauthAccess"#,
            r#"Token":"OauthCamelSecret88","signing_secret":"SigSec44","passphrase":"PassPhrase55"}"#,
            "\nauth2: Basic dXNlcjpwYXNzOTk= ",
            "hdr2: Cookie: sid=cookie_sec_11; ",
            "csrf=\"semi;cookie_sec_22\"\n",
            "unterminated: -----BEGIN EC PRIVATE KEY-----\nUNTERMINATED_PEM_BODY_NEVER_LEAK",
        ];
        for chunk in text_chunks {
            ctx.emit_event(
                Some(sid),
                RpcEventPayload::TextDelta(TextDeltaEvent {
                    turn_id,
                    delta: chunk.to_owned(),
                }),
            )
            .await?;
        }

        // Also verify `thinking.delta` scrubs chunk-split PEM & API keys.
        for chunk in [
            "plan -----BEGIN PRIVATE KEY-----\n",
            "THINKING_PEM_SECRET_XYZ\n",
            "-----END PRIVATE KEY-----\n",
            "tok=sk-ant-",
            "thinkingsecret0123456789 done",
        ] {
            ctx.emit_event(
                Some(sid),
                RpcEventPayload::ThinkingDelta(ThinkingDeltaEvent {
                    run_id,
                    turn_id,
                    delta: chunk.to_owned(),
                }),
            )
            .await?;
        }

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
async fn default_redactor_scrubs_chunk_split_pem_bearer_basic_urls_and_camel_case_deltas() {
    // Use RpcServerConfig::default() with ZERO registered literals (max_holdback_bytes() == 0).
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::new(ChunkSplitPatternHost), RpcServerConfig::default());

    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "stream split patterns".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;

    let mut wire_lines = Vec::new();
    loop {
        let line = client.read_raw_line().await.unwrap();
        let frame: RpcFrame = serde_json::from_str(line.trim()).unwrap();
        wire_lines.push(line);
        if matches!(frame, RpcFrame::Response(ref resp) if resp.id.as_ref() == Some(&prompt_id)) {
            break;
        }
    }

    let wire = wire_lines.join("");
    for forbidden in [
        "MIIEFAKEBODYLINE1234567890",
        "SECONDLINE_SECRET_PEM_BYTES",
        "eyJhbGciOiJIUzI1NiJ9",
        "payload_secret",
        "0123456789abcdef99",
        "SuperSecretPass99",
        "InlineCamelSecret77",
        "OauthCamelSecret88",
        "SigSec44",
        "PassPhrase55",
        "dXNlcjpwYXNzOTk=",
        "cookie_sec_11",
        "cookie_sec_22",
        "UNTERMINATED_PEM_BODY_NEVER_LEAK",
        "THINKING_PEM_SECRET_XYZ",
        "thinkingsecret0123456789",
    ] {
        assert!(
            !wire.contains(forbidden),
            "chunk-split secret `{forbidden}` leaked on wire with default redactor:\n{wire}"
        );
    }
    assert!(wire.contains(RPC_REDACTION_SENTINEL));

    // Also verify standalone RpcSecretRedactor::redact_str for URL userinfo, camelCase JSON
    // strings, Basic auth, passphrase, signing_secret, Cookie/Set-Cookie, and safe prose.
    let redactor = RpcSecretRedactor::empty();
    let url_json = r#"{"endpoint":"https://api.example.com","db":"postgres://admin:SuperSecretPass99@db.internal:5432/prod"}"#;
    let scrubbed_url = redactor.redact_str(url_json);
    assert_eq!(
        scrubbed_url,
        r#"{"endpoint":"https://api.example.com","db":"postgres://[REDACTED]@db.internal:5432/prod"}"#
    );
    assert_eq!(redactor.redact_str(&scrubbed_url), scrubbed_url);

    let camel_inline = r#"{"dbPassword":"MySecret99","oauthAccessToken":"RawTok99","passphrase":"P99","signing_secret":"S99","estimatedTokens":42,"secretHandle":"h1"}"#;
    let scrubbed_camel = redactor.redact_str(camel_inline);
    assert!(!scrubbed_camel.contains("MySecret99"));
    assert!(!scrubbed_camel.contains("RawTok99"));
    assert!(!scrubbed_camel.contains("P99"));
    assert!(!scrubbed_camel.contains("S99"));
    assert!(scrubbed_camel.contains(r#""estimatedTokens":42"#));
    assert!(scrubbed_camel.contains(r#""secretHandle":"h1""#));
    assert_eq!(redactor.redact_str(&scrubbed_camel), scrubbed_camel);

    let basic_auth = "Basic dXNlcjpwYXNz and Basic authentication prose";
    let scrubbed_basic = redactor.redact_str(basic_auth);
    assert_eq!(
        scrubbed_basic,
        "Basic [REDACTED] and Basic authentication prose"
    );
    assert_eq!(redactor.redact_str(&scrubbed_basic), scrubbed_basic);

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Non-blocking dispatch for all RpcRuntimeHost commands (no read-loop deadlock)
// ============================================================================

struct CallbackAndLockContentionHost {
    inner: InMemoryRpcHost,
    session_lock: Arc<tokio::sync::Mutex<()>>,
    prompt_acquired_lock: Arc<Notify>,
    delete_approved: AtomicBool,
    config_confirmed: AtomicBool,
}

#[async_trait]
impl RpcRuntimeHost for CallbackAndLockContentionHost {
    async fn prompt(
        &self,
        params: PromptParams,
        ctx: RpcContext,
    ) -> Result<PromptResult, RpcError> {
        let sid = params.session_id.unwrap_or_else(SessionId::initial);
        let _lock = self.session_lock.lock().await;
        self.prompt_acquired_lock.notify_one();
        let decision = ctx
            .request_permission(build_approval_request(
                "appr-prompt-under-lock",
                ApprovalSeverity::Medium,
                vec![CapabilitySpec::FsWrite {
                    root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                    subpath: None,
                    max_write_bytes: Some(512),
                }],
                SpeculationClass::None,
            ))
            .await
            .unwrap();
        assert!(matches!(decision, ApprovalDecision::ApprovedOnce { .. }));
        Ok(PromptResult {
            session_id: sid,
            run_id: RunId::initial(),
            turn_id: TurnId::initial(),
            finish_reason: Some(ProviderFinishReason::Stop),
            queued: false,
        })
    }

    async fn session_info(
        &self,
        params: SessionInfoParams,
        ctx: RpcContext,
    ) -> Result<SessionInfoResult, RpcError> {
        let _lock = self.session_lock.lock().await;
        self.inner.session_info(params, ctx).await
    }

    async fn session_delete(
        &self,
        params: oms_frontend_rpc::SessionDeleteParams,
        ctx: RpcContext,
    ) -> Result<oms_frontend_rpc::SessionDeleteResult, RpcError> {
        let decision = ctx
            .request_permission(build_approval_request(
                "appr-session-delete",
                ApprovalSeverity::Medium,
                vec![CapabilitySpec::FsWrite {
                    root_handle: ResourceHandleId::new("workspace-root").unwrap(),
                    subpath: None,
                    max_write_bytes: Some(512),
                }],
                SpeculationClass::None,
            ))
            .await
            .unwrap();
        assert!(matches!(decision, ApprovalDecision::ApprovedOnce { .. }));
        self.delete_approved.store(true, Ordering::SeqCst);
        Ok(oms_frontend_rpc::SessionDeleteResult {
            session_id: params.session_id,
            deleted: true,
        })
    }

    async fn config_set(
        &self,
        params: ConfigSetParams,
        ctx: RpcContext,
    ) -> Result<ConfigSetResult, RpcError> {
        let reply = ctx
            .request_dialog(DialogPrompt {
                session_id: None,
                kind: RpcDialogKind::Confirm,
                title: "Confirm config change".to_owned(),
                message: None,
                options: Vec::new(),
                placeholder: None,
                timeout: None,
            })
            .await?;
        assert_eq!(
            reply,
            oms_frontend_rpc::RpcDialogResponse::Confirmed { confirmed: true }
        );
        self.config_confirmed.store(true, Ordering::SeqCst);
        Ok(ConfigSetResult {
            key: params.key,
            value: params.value,
        })
    }
}

#[tokio::test]
async fn non_turn_host_commands_run_concurrently_without_deadlocking_callbacks_or_session_locks() {
    let prompt_acquired_lock = Arc::new(Notify::new());
    let host = Arc::new(CallbackAndLockContentionHost {
        inner: InMemoryRpcHost::new(),
        session_lock: Arc::new(tokio::sync::Mutex::new(())),
        prompt_acquired_lock: Arc::clone(&prompt_acquired_lock),
        delete_approved: AtomicBool::new(false),
        config_confirmed: AtomicBool::new(false),
    });
    let (mut client, server_task) =
        RpcTestClient::spawn_server(Arc::clone(&host), RpcServerConfig::default());

    // 1. `session.delete` calling `ctx.request_permission` completes without deadlocking read loop.
    let del_id = client
        .send_request(
            "session.delete",
            &oms_frontend_rpc::SessionDeleteParams {
                session_id: SessionId::new(9),
            },
        )
        .await;
    let del_approval_id = match client.read_frame().await.unwrap() {
        RpcFrame::Event(RpcEvent {
            payload: RpcEventPayload::PermissionRequest(perm),
            ..
        }) => perm.approval_id,
        other => panic!("expected permission.request for session.delete, got {other:?}"),
    };
    let (perm_ack, _) = client
        .call(
            "permission.respond",
            &PermissionRespondParams {
                approval_id: del_approval_id,
                outcome: RpcPermissionOutcome::Selected {
                    option_id: "allow_once".to_owned(),
                },
            },
        )
        .await;
    assert!(perm_ack.ok);
    let (del_resp, _) = client.wait_for_response(&del_id).await;
    assert!(del_resp.ok);
    assert!(host.delete_approved.load(Ordering::SeqCst));

    // 2. `config.set` calling `ctx.request_dialog` completes without deadlocking read loop.
    let cfg_id = client
        .send_request(
            "config.set",
            &ConfigSetParams {
                key: "ui.theme".to_owned(),
                value: json!("dark"),
            },
        )
        .await;
    let dialog_id = match client.read_frame().await.unwrap() {
        RpcFrame::Event(RpcEvent {
            payload: RpcEventPayload::DialogRequest(dlg),
            ..
        }) => dlg.dialog_id,
        other => panic!("expected dialog.request for config.set, got {other:?}"),
    };
    let (dlg_ack, _) = client
        .call(
            "dialog.respond",
            &oms_frontend_rpc::DialogRespondParams {
                dialog_id,
                response: oms_frontend_rpc::RpcDialogResponse::Confirmed { confirmed: true },
            },
        )
        .await;
    assert!(dlg_ack.ok);
    let (cfg_resp, _) = client.wait_for_response(&cfg_id).await;
    assert!(cfg_resp.ok);
    assert!(host.config_confirmed.load(Ordering::SeqCst));

    // 3. `prompt` holds `session_lock` while awaiting `permission.respond`, and client sends
    //    `session.info` (which contends on `session_lock`) BEFORE sending `permission.respond`.
    //    Because `session.info` runs off the read loop, `permission.respond` is still delivered
    //    and BOTH requests finish cleanly instead of deadlocking.
    let prompt_id = client
        .send_request(
            "prompt",
            &PromptParams {
                session_id: Some(SessionId::initial()),
                text: "hold session lock".to_owned(),
                attachments: Vec::new(),
                streaming_behavior: None,
            },
        )
        .await;
    prompt_acquired_lock.notified().await;
    let prompt_approval_id = match client.read_frame().await.unwrap() {
        RpcFrame::Event(RpcEvent {
            payload: RpcEventPayload::PermissionRequest(perm),
            ..
        }) => perm.approval_id,
        other => panic!("expected permission.request for prompt, got {other:?}"),
    };

    // Send contending `session.info` BEFORE answering the approval.
    let info_id = client
        .send_request(
            "session.info",
            &SessionInfoParams {
                session_id: Some(SessionId::initial()),
            },
        )
        .await;
    // Now answer `permission.respond` — must not be blocked behind `session.info`!
    let perm_id = client
        .send_request(
            "permission.respond",
            &PermissionRespondParams {
                approval_id: prompt_approval_id,
                outcome: RpcPermissionOutcome::Selected {
                    option_id: "allow_once".to_owned(),
                },
            },
        )
        .await;

    let mut completed = Vec::new();
    while completed.len() < 3 {
        match client.read_frame().await.unwrap() {
            RpcFrame::Response(resp) => {
                assert!(resp.ok, "unexpected error response: {resp:?}");
                completed.push(resp.id.unwrap());
            }
            RpcFrame::Event(_) => {}
            other @ RpcFrame::Request(_) => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(completed.contains(&prompt_id));
    assert!(completed.contains(&info_id));
    assert!(completed.contains(&perm_id));

    let _ = client.close_input().await;
    server_task.await.unwrap().unwrap();
}
