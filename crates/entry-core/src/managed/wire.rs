//! `meshrix.managed-endpoint/1` wire model — the independent serde twin of the
//! canonical contract in `@meshrix/contracts/managed-endpoints`. Closed
//! structs: unknown fields are rejected, credentials never appear inside the
//! endpoint/task views.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MANAGED_ENDPOINT_PROTOCOL: &str = "meshrix.managed-endpoint/1";
pub const DEVICE_CREDENTIAL_HEADER: &str = "x-meshrix-device-credential";

fn credential_pattern_ok(value: &str) -> bool {
    value.len() >= 24
        && (value.starts_with("mdc_") || value.starts_with("met_"))
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn device_credential_ok(value: &str) -> bool {
    value.starts_with("mdc_") && credential_pattern_ok(value)
}

pub fn enrollment_token_ok(value: &str) -> bool {
    value.starts_with("met_") && credential_pattern_ok(value)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedCapability {
    pub capability_id: String,
    pub label: String,
    pub kind: ManagedCapabilityKind,
    pub input_schema: Value,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedCapabilityKind {
    Command,
    Agent,
}

/// Logical workspace declaration published in the catalog — the device
/// binds the id to a local path; paths never cross the wire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedWorkspace {
    pub workspace_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedEndpoint {
    pub endpoint_id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub label: String,
    pub kind: ManagedEndpointKind,
    pub state: ManagedEndpointState,
    pub generation: u64,
    pub allowed_capability_ids: Vec<String>,
    pub published_capabilities: Vec<ManagedCapability>,
    #[serde(default)]
    pub published_workspaces: Vec<ManagedWorkspace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedEndpointKind {
    Workstation,
    Shared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedEndpointState {
    Pending,
    Active,
    Revoked,
}

/// Detached task attestation relayed byte-for-byte from the submitting
/// authority; verified on the device against the organization policy sheet
/// and pinned local Ed25519 keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedSignature {
    pub algorithm: String,
    pub key_id: String,
    pub payload: Value,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedSignaturePolicyResponse {
    pub policy: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedTaskAssignment {
    pub protocol: String,
    pub task_id: String,
    pub endpoint_id: String,
    pub organization_id: String,
    pub capability_id: String,
    pub capability_revision: u64,
    /// Logical workspace the member referenced — the device resolves it to
    /// a configured local path; absent means no workspace binding.
    #[serde(default)]
    pub workspace_id: Option<String>,
    pub input: Value,
    pub lease_id: String,
    pub lease_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ManagedSignature>,
}

impl ManagedTaskAssignment {
    pub fn protocol_ok(&self) -> bool {
        self.protocol == MANAGED_ENDPOINT_PROTOCOL
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedTaskOutcome {
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub state: ManagedTaskOutcomeState,
    pub result: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedTaskOutcomeState {
    Succeeded,
    Failed,
    Cancelled,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPollResponse {
    pub protocol: String,
    pub assignments: Vec<ManagedTaskAssignment>,
    pub controls: Vec<ManagedPollControl>,
    pub permission_resolutions: Vec<ManagedPermissionResolution>,
}

/// Start is an explicit authorization gate: the worker must not launch on
/// denial, a requested cancel, or a response that cannot be proven current.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedStartResponse {
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub authorized: bool,
    pub cancel_requested: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedRequester {
    pub tenant_id: String,
    pub organization_id: String,
    pub subject_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedTaskView {
    pub task_id: String,
    pub request_id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub endpoint_id: String,
    pub capability_id: String,
    pub capability_revision: u64,
    pub input: Value,
    pub requester: ManagedRequester,
    pub work_item_id: String,
    pub state: String,
    pub cancel_requested: bool,
    /// Logical workspace binding echoed from the request; empty when none.
    #[serde(default)]
    pub workspace_id: String,
    #[serde(default)]
    pub signature: Option<ManagedSignature>,
    /// Required nullable projection fields — a missing key is malformed,
    /// not an absent value.
    pub result: Value,
    /// Required string; empty when the server carries no domain code.
    pub error_code: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// Required; 0 when the task has not terminally settled.
    pub terminal_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedCompletionResponse {
    pub task: ManagedTaskView,
    pub idempotent: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPollControl {
    #[serde(rename = "type")]
    pub kind: String,
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPermissionResolution {
    pub permission_id: String,
    pub task_id: String,
    pub lease_id: String,
    pub lease_seq: u64,
    pub resolution: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedEnrollResponse {
    pub protocol: String,
    pub endpoint: ManagedEndpoint,
    pub device: ManagedEnrolledDevice,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedEnrolledDevice {
    pub endpoint_id: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPermissionCreated {
    pub permission: ManagedPermissionRecord,
    pub idempotent: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPermissionRecord {
    pub permission_id: String,
    pub task_id: String,
    pub state: String,
    pub prompt: Value,
    /// Required nullable — missing key is malformed.
    #[serde(deserialize_with = "Option::deserialize")]
    pub selected_option_id: Option<String>,
}

/// Structured timeline event — the device owns `seq` (strictly increasing
/// and above the stored tail, gaps legal) and `at`; `task.*` kinds are
/// reserved for protocol lifecycle and never emitted by a worker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedTaskEvent {
    pub seq: u64,
    pub kind: String,
    pub at: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedEventResponse {
    pub task_id: String,
    pub accepted: u64,
    pub last_seq: u64,
}

/// Server poll input — `batchSize: 0` is control-only polling at local
/// capacity; `acknowledgedPermissionIds` stops resolution re-delivery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedPollRequest {
    pub batch_size: u32,
    pub wait_ms: u64,
    pub lease_timeout_ms: u64,
    #[serde(default)]
    pub acknowledged_permission_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedErrorBody {
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}
