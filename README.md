# oms-frontend-rpc

Headless JSON-line embedding RPC protocol (`--mode rpc`) frontend for [OMS](https://github.com/Oh-My-Soup/oms-next), implementing OMS v2 Slot 6 (`RFC-0001`).

Designed for embedding OMS inside desktop applications, IDEs, editors, CI automation, and multi-agent orchestrators over any async byte stream (`AsyncBufRead` + `AsyncWrite`, such as `stdin`/`stdout` or pipes).

## Wire Protocol

Every message on the wire is a single UTF-8 JSON object terminated by `\n`, discriminated by `"type"`:

- **`request`** (`RpcRequest`): Client-to-server command or server-to-host reverse RPC callback (`host_tool.invoke`, `uri.read`, `uri.write`), correlated by bounded `id` (`RpcRequestId`).
- **`response`** (`RpcResponse`): Correlated reply carrying `ok: true` + `result`, or `ok: false` + structured `error` (`RpcErrorCode`).
- **`event`** (`RpcEvent`): Monotonically sequenced (`seq`) runtime event (`turn.start`, `text.delta`, `thinking.delta`, `tool.start`, `tool.progress`, `tool.end`, `subagent.event`, `permission.request`, `dialog.request`, `turn.end`, `error`, `session.ready`, `host_tool.cancel`, `uri.cancel`).

### Command Surface

Implement `RpcRuntimeHost` to bridge `RpcServer` to `oms-engine` / `oms-next`, or use `InMemoryRpcHost` for offline harnesses and testing:

- **Protocol control**: `rpc.hello`, `rpc.ping`, `rpc.event_filter`
- **Turn control**: `prompt`, `steer`, `follow_up`, `abort`, `retry`, `compact`, `shake`, `handoff`
- **Session & conversation tree**: `session.info`, `session.list`, `session.new`, `session.resume`, `session.branch`, `session.fork`, `session.tree`, `session.rewind`, `session.delete`, `session.label`, `session.pin`, `session.export`
- **Models, configuration, context, notes & todos**: `model.list`, `model.set`, `effort.set`, `preset.list`, `preset.set`, `mode.set`, `config.get`, `config.set`, `context.inspect`, `notes.list`, `notes.add`, `notes.remove`, `notes.clear`, `notes.pin`, `todo.list`, `todo.set`, `todo.update`, `todo.clear`
- **Host-owned tools & URI callbacks**: `host_tool.register`, `host_tool.unregister`, `host_tool.list`, `host_tool.invoke` (reverse RPC), `uri.register`, `uri.unregister`, `uri.list`, `uri.read` (reverse RPC), `uri.write` (reverse RPC)
- **Subagents, jobs, dialogs, permissions & auth**: `subagent.list`, `subagent.focus`, `subagent.cancel`, `jobs.list`, `jobs.cancel`, `dialog.respond`, `permission.respond`, `auth.status`, `auth.login`, `auth.rotate`

Host-owned tools, host URIs, and `prompt` attachments are off by default. `rpc.hello` reports them as `false`, and the server answers with `not_supported` until the runtime host declares them in `RpcRuntimeHost::capabilities`.

## RFC-0001 Security Model

- **Zero `unsafe` Code (`CS-15`, `CS-64`)**: Enforced crate-wide via `#![forbid(unsafe_code)]`.
- **Strict `R16` Permission/Dialog Isolation**: `RpcPermissionGate` implements `oms_sdk::TrustedApprovalChannel` on a dedicated `permission.request` / `permission.respond` path completely disjoint from non-security `dialog.request` / `dialog.respond`. High-risk destructive capabilities (`SecretUse`, networked `ProcessSpawn`, `Delegate`) and `ApprovalSeverity::Critical` fail closed immediately (`hard_denial = true`). A request waits until the client answers, aborts the turn, or disconnects; a host can set `RpcPermissionPolicy::timeout`. Timeouts, unknown options, mismatched `approval_id`s, and disconnects always end in `ApprovalDecision::Denied`.
- **Brokered Credentials (`CS-54`, `R19`)**: `auth.status`, `auth.login`, and `auth.rotate` exchange only opaque `oms_contracts::SecretHandleId` handles and non-secret metadata—never raw tokens.
- **Universal Outbound Secret Redaction (`CS-55`, `CS-56`)**: Every outbound frame passes through `RpcSecretRedactor` combining Verus-verified `oms_security_runtime::StreamingLiteralRedactor` (including chunk-boundary-safe holdback on `text.delta` / `thinking.delta`) with deterministic PEM, Bearer, provider-prefix, and JSON field scrubbing.
- **Strict Transport & Registry Bounds (`CS-34`, `CS-36`, `CS-37`)**: Inbound lines exceeding `max_line_bytes` are discarded without unbounded allocation and answered with `frame_too_large` while keeping the stream alive. Reserved URI schemes (`file`, `http`, `https`, `skill`, `oms`, etc.) cannot be shadowed by `uri.register`. All counters use checked arithmetic.

## Development

Requires Rust 1.100.1 with `oms-contracts` and `oms-engine` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
