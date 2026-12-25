//! Host-owned tool registration and reverse RPC callback DTOs (`host_tool.*`, `uri.*`).

use oms_contracts::LogicalCallId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::{HostToolName, HostUriScheme};

/// Schema definition for a host-owned tool registered via `host_tool.register`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostToolDefinition {
    /// Validated unique tool name.
    pub name: HostToolName,
    /// Human-readable description surfaced to the model.
    pub description: String,
    /// JSON Schema object describing accepted tool arguments.
    pub parameters: Value,
    /// Optional display label for UI surfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// When `true`, tool is read-only and does not mutate external state.
    #[serde(default)]
    pub read_only: bool,
}

/// Parameters for `host_tool.register`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostToolRegisterParams {
    /// Tool definitions to register.
    pub tools: Vec<HostToolDefinition>,
    /// When `true`, replace all previously registered host tools; when `false`, upsert.
    #[serde(default)]
    pub replace: bool,
}

/// Result for `host_tool.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostToolRegisterResult {
    /// Active sorted list of registered host tool names after the update.
    pub registered: Vec<HostToolName>,
}

/// Parameters for `host_tool.unregister`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostToolUnregisterParams {
    /// Tool names to remove from the host tool registry.
    pub names: Vec<HostToolName>,
}

/// Result for `host_tool.unregister`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostToolUnregisterResult {
    /// Remaining registered host tool names.
    pub remaining: Vec<HostToolName>,
}

/// Parameters for `host_tool.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostToolListParams {}

/// Result for `host_tool.list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostToolListResult {
    /// Currently registered host-owned tool definitions.
    pub tools: Vec<HostToolDefinition>,
}

/// Reverse RPC request parameters sent by the server (`host_tool.invoke`) to ask the embedding
/// host to execute a registered host-owned tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostToolInvokeParams {
    /// OMS logical call identifier for journal correlation.
    pub tool_call_id: LogicalCallId,
    /// Name of the registered host-owned tool to execute.
    pub name: HostToolName,
    /// Validated JSON arguments passed to the host tool.
    pub arguments: Value,
}

/// Single content item returned by the host in [`HostToolInvokeResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostToolContent {
    /// Plain text or Markdown output block.
    Text {
        /// Output text.
        text: String,
    },
    /// Structured JSON output block.
    Json {
        /// Structured JSON payload.
        value: Value,
    },
}

/// Reverse RPC response result returned by the host for `host_tool.invoke`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostToolInvokeResult {
    /// Structured content items produced by the tool.
    #[serde(default)]
    pub content: Vec<HostToolContent>,
    /// When `true`, signals that the tool invocation returned an application-level error.
    #[serde(default)]
    pub is_error: bool,
    /// Optional auxiliary JSON metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

impl HostToolInvokeResult {
    /// Convenience constructor for a single plain-text success result.
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![HostToolContent::Text { text: text.into() }],
            is_error: false,
            metadata: None,
        }
    }

    /// Convenience constructor for a plain-text tool error result.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![HostToolContent::Text {
                text: message.into(),
            }],
            is_error: true,
            metadata: None,
        }
    }
}

/// Registration entry for a host-owned URI scheme (`uri.register`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriSchemeDefinition {
    /// Validated lowercase non-reserved URI scheme without `://` (e.g. `"notion"`, `"db"`).
    pub scheme: HostUriScheme,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// When `true`, the runtime may invoke `uri.write` reverse callbacks for this scheme.
    #[serde(default)]
    pub writable: bool,
    /// When `true`, resolved resources are treated as immutable snapshots.
    #[serde(default)]
    pub immutable: bool,
}

/// Parameters for `uri.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriRegisterParams {
    /// Scheme definitions to register.
    pub schemes: Vec<HostUriSchemeDefinition>,
    /// When `true`, replace all previously registered schemes; when `false`, upsert.
    #[serde(default)]
    pub replace: bool,
}

/// Result for `uri.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriRegisterResult {
    /// Active sorted list of registered host URI schemes.
    pub schemes: Vec<HostUriScheme>,
}

/// Parameters for `uri.unregister`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriUnregisterParams {
    /// URI schemes to unregister.
    pub schemes: Vec<HostUriScheme>,
}

/// Result for `uri.unregister`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriUnregisterResult {
    /// Remaining registered host URI schemes.
    pub remaining: Vec<HostUriScheme>,
}

/// Parameters for `uri.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriListParams {}

/// Result for `uri.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriListResult {
    /// Currently registered host URI scheme definitions.
    pub schemes: Vec<HostUriSchemeDefinition>,
}

/// Reverse RPC request parameters sent by the server (`uri.read`) to resolve a host-owned URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriReadParams {
    /// Full URI string using a registered host scheme (e.g. `"notion://page/123"`).
    pub uri: String,
}

/// Reverse RPC response result returned by the host for `uri.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriReadResult {
    /// UTF-8 resource contents.
    pub content: String,
    /// MIME media type (defaults to `"text/plain"`).
    #[serde(default = "default_text_plain")]
    pub content_type: String,
    /// Whether this specific resolved resource is immutable.
    #[serde(default)]
    pub immutable: bool,
    /// Optional resolution notes surfaced alongside the resource.
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Reverse RPC request parameters sent by the server (`uri.write`) to update a writable host URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriWriteParams {
    /// Full URI string using a registered writable host scheme.
    pub uri: String,
    /// UTF-8 content to write.
    pub content: String,
}

/// Reverse RPC response result returned by the host for `uri.write`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUriWriteResult {
    /// Number of UTF-8 bytes written by the host.
    pub written_bytes: usize,
}

fn default_text_plain() -> String {
    "text/plain".to_owned()
}
