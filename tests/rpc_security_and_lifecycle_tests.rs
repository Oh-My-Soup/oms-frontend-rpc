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
    BranchId, CapabilityEpoch, CapabilitySpec, CompactionStrategy, ContentDigest,
    ExecutionContextScope, FsConstraints, LeaseEpoch, LogicalCallId, PolicyEpoch,
    ProviderFinishReason, ResourceHandleId, RunId, SecretHandleId, SessionId, SessionNoteId,
    SpeculationClass, TurnId,
};
use oms_frontend_rpc::{
    AuthLoginParams, CompactParams, CompactResult, ConfigGetParams, ConfigSetParams, DialogBroker,
    DialogPrompt, HostToolDefinition, HostToolInvokeParams, HostToolName, HostToolRegisterParams,
    HostToolRegistry, HostToolUnregisterParams, HostUriRegisterParams, HostUriRegistry,
    HostUriScheme, HostUriSchemeDefinition, HostUriUnregisterParams, InMemoryRpcHost,
    MAX_CONCURRENT_RPC_TASKS, MIN_ALLOWED_RPC_LINE_BYTES, NotesAddParams, PermissionRespondParams,
    PromptParams, PromptResult, ProviderId, RPC_REDACTION_SENTINEL, RetryParams, RetryResult,
    ReverseRpcBridge, ReverseRpcTransport, RpcApprovalId, RpcAuthLoginMode, RpcContext,
    RpcDialogKind, RpcError, RpcErrorCode, RpcEvent, RpcEventEmitter, RpcEventPayload, RpcFrame,
    RpcPermissionGate, RpcPermissionOutcome, RpcPermissionPolicy, RpcRequest, RpcRequestId,
    RpcResponse, RpcRuntimeHost, RpcSecretRedactor, RpcServer, RpcServerConfig,
    SessionExportFormat, SessionExportParams, SessionInfoParams, SessionInfoResult,
    SessionListParams, SessionNewParams, SessionNewResult, TurnEndEvent, TurnStartEvent,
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

    // Seed config entries with secret keys and non-string sensitive values.
    for (key, value) in [
        ("sk-live-mapkeysecret0123456789", json!("ok")),
        ("literal-map-key-secret-99", json!("ok")),
        ("db.password", json!(12_345_678)),
        ("service.api_key", json!({ "value": "nested-raw-secret" })),
        ("oauth.token", json!(["array-raw-secret"])),
    ] {
        let (set_resp, _) = client
            .call(
                "config.set",
                &ConfigSetParams {
                    key: key.to_owned(),
                    value,
                },
            )
            .await;
        assert!(set_resp.ok);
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
            timeout: Duration::from_secs(60),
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
            strategy: params.strategy.unwrap_or(CompactionStrategy::Soft),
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
        note_added.result.unwrap()["note"]["created_at_ms"],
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
