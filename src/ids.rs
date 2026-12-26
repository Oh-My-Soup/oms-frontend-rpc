//! Validated bounded typed identifiers for the headless RPC frontend (`CS-27`, `CS-34`, `CS-37`).
//!
//! Core runtime identities (`SessionId`, `BranchId`, `RunId`, `TurnId`, `LogicalCallId`,
//! `LeaseEpoch`, `SessionNoteId`, `ModelPresetName`, `SecretHandleId`) are imported directly
//! from `oms-contracts`. This module defines bounded, fail-closed newtypes for RPC-surface
//! correlation and resource identifiers.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::error::{MAX_HOST_URI_SCHEME_LEN, MAX_RPC_ID_LEN, RpcError};

/// Built-in OMS and web URI schemes that an embedding host may NEVER shadow (`CS-34`).
const RESERVED_URI_SCHEMES: &[&str] = &[
    "artifact",
    "blob",
    "data",
    "file",
    "ftp",
    "http",
    "https",
    "javascript",
    "memory",
    "oms",
    "skill",
    "ws",
    "wss",
];

fn validate_bounded_id(raw: &str, field: &'static str) -> Result<(), RpcError> {
    if raw.is_empty() {
        return Err(RpcError::invalid_params(format!(
            "`{field}` must not be empty"
        )));
    }
    if raw.len() > MAX_RPC_ID_LEN {
        return Err(RpcError::invalid_params(format!(
            "`{field}` length {} exceeds maximum {MAX_RPC_ID_LEN}",
            raw.len()
        )));
    }
    if raw.trim() != raw {
        return Err(RpcError::invalid_params(format!(
            "`{field}` must not have leading or trailing whitespace"
        )));
    }
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(RpcError::invalid_params(format!(
            "`{field}` must not contain NUL or ASCII control characters"
        )));
    }
    Ok(())
}

macro_rules! define_rpc_id {
    ($(#[$meta:meta])* $name:ident, $field:literal) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct a bounded identifier, failing closed on empty, oversized,
            /// whitespace-padded, or control-character inputs.
            pub fn new(raw: impl Into<String>) -> Result<Self, RpcError> {
                let value = raw.into();
                validate_bounded_id(&value, $field)?;
                Ok(Self(value))
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = RpcError;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                Self::new(raw)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(de::Error::custom)
            }
        }
    };
}

define_rpc_id!(
    /// Bounded correlation identifier attached to an [`crate::RpcRequest`] / [`crate::RpcResponse`].
    RpcRequestId,
    "request_id"
);

define_rpc_id!(
    /// Bounded correlation identifier binding a `permission.request` to its `permission.respond` (`R16`).
    RpcApprovalId,
    "approval_id"
);

define_rpc_id!(
    /// Bounded correlation identifier binding a non-security `dialog.request` to `dialog.respond`.
    RpcDialogId,
    "dialog_id"
);

impl RpcDialogId {
    /// Static fallback identifier used only when translating an upstream untrusted dialog ID that
    /// fails bounded validation.
    pub(crate) fn fallback() -> Self {
        Self("dialog-fallback".to_owned())
    }
}

define_rpc_id!(
    /// Bounded identifier for a spawned subagent tracked by the runtime host.
    SubagentId,
    "subagent_id"
);

define_rpc_id!(
    /// Bounded identifier for a background asynchronous job tracked by the runtime host.
    JobId,
    "job_id"
);

define_rpc_id!(
    /// Bounded identifier for a session todo item.
    TodoItemId,
    "todo_id"
);

define_rpc_id!(
    /// Bounded identifier for a model or authentication provider (e.g. `"openai"`, `"anthropic"`).
    ProviderId,
    "provider_id"
);

/// Validated bounded name for a host-owned tool registered via `host_tool.register`.
///
/// Accepts `1..=128` ASCII bytes starting with an ASCII letter or digit and containing only
/// ASCII letters, digits, `.`, `-`, or `_`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct HostToolName(String);

impl HostToolName {
    /// Validate and construct a bounded [`HostToolName`].
    pub fn new(raw: impl Into<String>) -> Result<Self, RpcError> {
        let value = raw.into();
        validate_bounded_id(&value, "host_tool.name")?;
        let Some(first) = value.bytes().next() else {
            return Err(RpcError::invalid_params(
                "`host_tool.name` must not be empty",
            ));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(RpcError::invalid_params(
                "`host_tool.name` must start with an ASCII letter or digit",
            ));
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            return Err(RpcError::invalid_params(
                "`host_tool.name` must contain only ASCII letters, digits, `.`, `-`, or `_`",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the validated tool name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for HostToolName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for HostToolName {
    type Err = RpcError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl fmt::Display for HostToolName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HostToolName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}

/// Validated lowercase RFC 3986 URI scheme owned by the embedding host (`uri.register`).
///
/// Rejects reserved OMS and web schemes (`file`, `http`, `https`, `ws`, `wss`, `data`,
/// `javascript`, `skill`, `oms`, `blob`, `artifact`, `memory`) fail-closed (`CS-34`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct HostUriScheme(String);

impl HostUriScheme {
    /// Validate and normalize a host-owned URI scheme (lowercase, without trailing `://`).
    pub fn new(raw: impl Into<String>) -> Result<Self, RpcError> {
        let value = raw.into().trim().to_ascii_lowercase();
        if value.is_empty() {
            return Err(RpcError::invalid_params("`uri.scheme` must not be empty"));
        }
        if value.len() > MAX_HOST_URI_SCHEME_LEN {
            return Err(RpcError::invalid_params(format!(
                "`uri.scheme` length {} exceeds maximum {MAX_HOST_URI_SCHEME_LEN}",
                value.len()
            )));
        }
        let Some(first) = value.bytes().next() else {
            return Err(RpcError::invalid_params("`uri.scheme` must not be empty"));
        };
        if !first.is_ascii_lowercase() {
            return Err(RpcError::invalid_params(
                "`uri.scheme` must start with an ASCII letter",
            ));
        }
        if !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')
        }) {
            return Err(RpcError::invalid_params(
                "`uri.scheme` must contain only RFC 3986 scheme characters `[a-z0-9+.-]`",
            ));
        }
        if RESERVED_URI_SCHEMES.contains(&value.as_str()) {
            return Err(RpcError::permission_denied(format!(
                "URI scheme `{value}://` is reserved by OMS and cannot be claimed by an RPC host"
            )));
        }
        Ok(Self(value))
    }

    /// Extract and validate the scheme prefix from a `scheme://...` URI string.
    pub fn parse_from_uri(uri: &str) -> Result<Self, RpcError> {
        let Some((scheme_part, rest)) = uri.split_once("://") else {
            return Err(RpcError::invalid_params(
                "host URI must include a `scheme://` prefix",
            ));
        };
        if rest.is_empty() {
            return Err(RpcError::invalid_params(
                "host URI must not have an empty body after `://`",
            ));
        }
        if uri.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(RpcError::invalid_params(
                "host URI must not contain NUL or ASCII control characters",
            ));
        }
        Self::new(scheme_part)
    }

    /// Borrow the normalized lowercase scheme name (without `://`).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for HostUriScheme {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for HostUriScheme {
    type Err = RpcError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::new(raw)
    }
}

impl fmt::Display for HostUriScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HostUriScheme {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(de::Error::custom)
    }
}
