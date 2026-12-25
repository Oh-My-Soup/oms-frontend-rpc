//! Structured RPC protocol error codes, wire error payloads, and explicit protocol bounds (`CS-37`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Current JSON-line embedding RPC protocol version.
pub const RPC_PROTOCOL_VERSION: u32 = 1;

/// Default maximum byte length of a single inbound or outbound JSON-line frame (1 MiB, `CS-37`).
pub const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;

/// Absolute hard ceiling on configurable `max_line_bytes` (4 MiB, `CS-37`).
pub const MAX_ALLOWED_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Minimum allowed configurable `max_line_bytes` (512 bytes), sized strictly above worst-case
/// error and overflow fallback frames (`CS-37`).
pub const MIN_ALLOWED_RPC_LINE_BYTES: usize = 512;

/// Maximum UTF-8 byte length for a request, dialog, approval, subagent, job, or todo identifier.
pub const MAX_RPC_ID_LEN: usize = 128;

/// Maximum UTF-8 byte length for an RPC method name.
pub const MAX_RPC_METHOD_LEN: usize = 64;

/// Maximum UTF-8 byte length for a host URI scheme name.
pub const MAX_HOST_URI_SCHEME_LEN: usize = 32;

/// Maximum number of host-owned tools that may be registered simultaneously (`CS-37`).
pub const MAX_HOST_TOOLS: usize = 256;

/// Maximum number of host-owned URI schemes that may be registered simultaneously (`CS-37`).
pub const MAX_HOST_URI_SCHEMES: usize = 64;

/// Maximum number of concurrent in-flight reverse RPC callbacks (`host_tool.invoke`, `uri.read`, `uri.write`).
pub const MAX_PENDING_REVERSE_REQUESTS: usize = 256;

/// Maximum number of concurrent pending approval prompts (`R16`).
pub const MAX_PENDING_APPROVALS: usize = 128;

/// Maximum number of concurrent pending non-security host UI dialogs.
pub const MAX_PENDING_DIALOGS: usize = 128;

/// Maximum number of event names in an event filter list (`CS-37`).
pub const MAX_EVENT_FILTER_NAMES: usize = 128;

/// Maximum number of todo items tracked per session (`CS-37`).
pub const MAX_TODO_ITEMS: usize = 512;

/// Maximum number of prompt attachments per turn request (`CS-37`).
pub const MAX_PROMPT_ATTACHMENTS: usize = 64;

/// Maximum number of queued outbound frames before applying backpressure (`CS-37`).
pub const MAX_RPC_OUTBOUND_QUEUE: usize = 512;

/// Maximum number of concurrent in-flight async command tasks per RPC connection (`CS-37`).
pub const MAX_CONCURRENT_RPC_TASKS: usize = 128;

/// Maximum number of concurrent buffered streaming delta streams tracked per connection (`CS-37`).
pub const MAX_ACTIVE_DELTA_STREAMS: usize = 256;

/// Default timeout awaiting a reverse RPC callback response from the embedding host.
pub const DEFAULT_REVERSE_RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout awaiting an operator permission response before failing closed (`R16`).
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout awaiting a non-security dialog response before failing closed.
pub const DEFAULT_DIALOG_TIMEOUT: Duration = Duration::from_secs(60);

/// Machine-readable error codes returned on `RpcResponse` and `error` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcErrorCode {
    /// Line was not valid UTF-8 or valid JSON.
    ParseError,
    /// Line exceeded the configured `max_line_bytes` transport cap (`CS-37`).
    FrameTooLarge,
    /// Frame violated protocol structure, field constraints, or direction rules.
    InvalidRequest,
    /// Requested RPC method name is unknown.
    MethodNotFound,
    /// Method parameters failed schema or semantic validation.
    InvalidParams,
    /// Target session does not exist.
    SessionNotFound,
    /// Target session already has an active turn in flight.
    SessionBusy,
    /// Operation is not supported by the active runtime host.
    NotSupported,
    /// Caller lacks authority for the requested action.
    Unauthorized,
    /// Operation was denied by security policy or operator (`R16`).
    PermissionDenied,
    /// Approval reply did not match a pending approval request (`R16`).
    ApprovalMismatch,
    /// Conflicting state or duplicate registration.
    Conflict,
    /// Referenced resource, entry, subagent, job, note, or dialog was not found.
    NotFound,
    /// Operation or host callback timed out.
    Timeout,
    /// Operation or host callback was cancelled or the peer disconnected.
    Cancelled,
    /// Hard protocol bound was reached (`CS-37`).
    LimitExceeded,
    /// Reverse RPC host callback returned an error.
    HostCallbackFailed,
    /// Unexpected internal runtime or I/O error.
    InternalError,
}

impl RpcErrorCode {
    /// Canonical lowercase snake-case string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::FrameTooLarge => "frame_too_large",
            Self::InvalidRequest => "invalid_request",
            Self::MethodNotFound => "method_not_found",
            Self::InvalidParams => "invalid_params",
            Self::SessionNotFound => "session_not_found",
            Self::SessionBusy => "session_busy",
            Self::NotSupported => "not_supported",
            Self::Unauthorized => "unauthorized",
            Self::PermissionDenied => "permission_denied",
            Self::ApprovalMismatch => "approval_mismatch",
            Self::Conflict => "conflict",
            Self::NotFound => "not_found",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::LimitExceeded => "limit_exceeded",
            Self::HostCallbackFailed => "host_callback_failed",
            Self::InternalError => "internal_error",
        }
    }
}

/// Structured wire error body carried on failed responses and `error` events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcErrorBody {
    /// Machine-readable error category.
    pub code: RpcErrorCode,
    /// Redacted human-readable diagnostic message.
    pub message: String,
    /// Optional hint indicating whether retrying the request later may succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    /// Optional structured auxiliary error details (redacted before wire transmission).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl RpcErrorBody {
    /// Construct a wire error body without auxiliary details.
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: None,
            details: None,
        }
    }

    /// Attach a `retryable` hint.
    pub const fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = Some(retryable);
        self
    }

    /// Attach auxiliary JSON details.
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

/// Errors produced by the headless RPC server, transport, registries, or runtime host.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum RpcError {
    /// Frame exceeded the strict maximum line length (`CS-37`).
    #[error("RPC frame exceeds maximum size ({size} > {max} bytes)")]
    FrameTooLarge {
        /// Observed frame size in bytes (saturated).
        size: usize,
        /// Configured hard maximum in bytes.
        max: usize,
    },

    /// Malformed UTF-8 or JSON on the wire.
    #[error("parse error: {0}")]
    ParseError(String),

    /// Protocol-level structured error mapped directly to [`RpcErrorCode`].
    #[error("{code:?}: {message}")]
    Protocol {
        /// Machine-readable error code.
        code: RpcErrorCode,
        /// Diagnostic message.
        message: String,
        /// Optional retryable hint.
        retryable: Option<bool>,
        /// Optional structured details.
        details: Option<Value>,
    },

    /// Underlying async stream I/O failure.
    #[error("RPC transport I/O error: {0}")]
    Io(String),
}

impl RpcError {
    /// Construct a protocol error with an explicit [`RpcErrorCode`].
    pub fn protocol(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self::Protocol {
            code,
            message: message.into(),
            retryable: None,
            details: None,
        }
    }

    /// Construct a retryable protocol error.
    pub fn retryable(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self::Protocol {
            code,
            message: message.into(),
            retryable: Some(true),
            details: None,
        }
    }

    /// Construct an `InvalidRequest` error.
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::InvalidRequest, message)
    }

    /// Construct a `MethodNotFound` error.
    pub fn method_not_found(method: &str) -> Self {
        Self::protocol(
            RpcErrorCode::MethodNotFound,
            format!("method not found: `{method}`"),
        )
    }

    /// Construct an `InvalidParams` error.
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::InvalidParams, message)
    }

    /// Construct a `SessionNotFound` error.
    pub fn session_not_found(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::SessionNotFound, message)
    }

    /// Construct a `SessionBusy` error.
    pub fn session_busy(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::SessionBusy, message)
    }

    /// Construct a `NotSupported` error (default fail-closed trait refusal).
    pub fn not_supported(method: &str) -> Self {
        Self::protocol(
            RpcErrorCode::NotSupported,
            format!("RPC command `{method}` is not supported by this runtime host"),
        )
    }

    /// Construct a `PermissionDenied` error.
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::PermissionDenied, message)
    }

    /// Construct an `ApprovalMismatch` error.
    pub fn approval_mismatch(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::ApprovalMismatch, message)
    }

    /// Construct a `NotFound` error.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::NotFound, message)
    }

    /// Construct a `Conflict` error.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::Conflict, message)
    }

    /// Construct a `Timeout` error.
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::Timeout, message)
    }

    /// Construct a `Cancelled` error.
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::Cancelled, message)
    }

    /// Construct a `LimitExceeded` error.
    pub fn limit_exceeded(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::LimitExceeded, message)
    }

    /// Construct a `HostCallbackFailed` error.
    pub fn host_callback_failed(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::HostCallbackFailed, message)
    }

    /// Construct an `InternalError`.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::protocol(RpcErrorCode::InternalError, message)
    }

    /// Return the wire [`RpcErrorCode`] corresponding to this error.
    pub const fn code(&self) -> RpcErrorCode {
        match self {
            Self::FrameTooLarge { .. } => RpcErrorCode::FrameTooLarge,
            Self::ParseError(_) => RpcErrorCode::ParseError,
            Self::Protocol { code, .. } => *code,
            Self::Io(_) => RpcErrorCode::InternalError,
        }
    }

    /// Convert this error into a structured [`RpcErrorBody`] for wire emission.
    pub fn to_wire_body(&self) -> RpcErrorBody {
        match self {
            Self::FrameTooLarge { size, max } => RpcErrorBody::new(
                RpcErrorCode::FrameTooLarge,
                format!("RPC frame exceeds maximum size ({size} > {max} bytes)"),
            ),
            Self::ParseError(message) => RpcErrorBody::new(RpcErrorCode::ParseError, message),
            Self::Protocol {
                code,
                message,
                retryable,
                details,
            } => RpcErrorBody {
                code: *code,
                message: message.clone(),
                retryable: *retryable,
                details: details.clone(),
            },
            Self::Io(message) => RpcErrorBody::new(RpcErrorCode::InternalError, message),
        }
    }
}
