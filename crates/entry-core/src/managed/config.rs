//! Managed device configuration — nonsecret facts on disk, the device
//! credential exclusively inside the custody adapter under a per-registration
//! reference. An unconfigured client remains startable and reports
//! `Unconfigured`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::custody::{select_custody_adapter, CustodyAdapter, CustodyOptions, CustodyPreference};
use crate::error::{entry_error, Result};
use crate::sandbox::SandboxMode;

use super::schema::{compile_managed_schema, default_object_schema};
use super::signature::{parse_verifying_key, TrustedSigningKey};
use super::wire::device_credential_ok;

pub const MANAGED_CONFIG_SCHEMA: &str = "meshrix-managed-config-1";
pub const MANAGED_DIR_NAME: &str = "managed";
pub const MANAGED_CREDENTIAL_REF_PREFIX: &str = "meshrix.managed-endpoint.credential";
pub(super) const DEFAULT_HOSTED_SERVER_ORIGIN: &str = "https://device.meshrix.io";
pub const DEFAULT_MAILBOX_CAPACITY: usize = 64;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 30_000;
pub const DEFAULT_MAX_IDLE_POLL_INTERVAL_MS: u64 = 60_000;
pub const MIN_POLL_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_HEARTBEAT_MS: u64 = 45_000;
pub const DEFAULT_LEASE_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_PROGRESS_FLUSH_MS: u64 = 2_000;
const MAX_POLL_INTERVAL_MS: u64 = 3_600_000;

fn default_true() -> bool {
    true
}

/// Local permission sovereignty mode for a capability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalMode {
    /// Routine inside-workspace operations follow normal governance, while
    /// high-risk or out-of-bounds operations require explicit local device
    /// operator approval.
    #[default]
    SandboxGuarded,
    /// Unattended sandbox-confined execution: routine low-risk in-sandbox
    /// permission prompts that pass command defense and risk checks are
    /// resolved locally with the least-escalating session-scoped option
    /// (never always/global/bypass), without requesting remote approval.
    /// High-risk or out-of-bounds operations still require explicit local
    /// operator approval (failing closed when headless).
    SandboxAuto,
    /// Every permission prompt requires explicit local operator approval on
    /// this device and is never satisfied by remote approval alone.
    StrictLocal,
    /// Every mutating or shell permission prompt is automatically denied.
    ReadOnly,
}

/// Per-capability controlled execution policy configured on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionSecurityPolicy {
    #[serde(default)]
    pub sandbox_mode: SandboxMode,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub require_signature: bool,
    /// Wrap cloud prompts in a randomized untrusted-task nonce boundary.
    #[serde(default = "default_true")]
    pub prompt_envelope: bool,
}

impl Default for ExecutionSecurityPolicy {
    fn default() -> Self {
        Self {
            sandbox_mode: SandboxMode::default(),
            approval_mode: ApprovalMode::default(),
            require_signature: false,
            prompt_envelope: true,
        }
    }
}

/// Local pull-only mailbox retention and polling controls. Cloud eviction
/// never deletes the device's retained journal copies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MailboxSettings {
    #[serde(default = "default_mailbox_capacity")]
    pub max_retained_tasks: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_ms: Option<u64>,
    /// Upper bound on the quiet gap after consecutive empty idle polls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_idle_poll_interval_ms: Option<u64>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub quarantine_suspicious: bool,
}

fn default_mailbox_capacity() -> usize {
    DEFAULT_MAILBOX_CAPACITY
}

fn is_true(value: &bool) -> bool {
    *value
}

impl Default for MailboxSettings {
    fn default() -> Self {
        Self {
            max_retained_tasks: DEFAULT_MAILBOX_CAPACITY,
            poll_interval_ms: None,
            max_idle_poll_interval_ms: None,
            quarantine_suspicious: true,
        }
    }
}

impl MailboxSettings {
    pub fn is_default(&self) -> bool {
        self.max_retained_tasks == DEFAULT_MAILBOX_CAPACITY
            && self.poll_interval_ms.is_none()
            && self.max_idle_poll_interval_ms.is_none()
            && self.quarantine_suspicious
    }

    pub fn poll_interval_ms(&self) -> u64 {
        self.poll_interval_ms.unwrap_or(DEFAULT_POLL_INTERVAL_MS)
    }

    pub fn max_idle_poll_interval_ms(&self) -> u64 {
        self.max_idle_poll_interval_ms
            .unwrap_or_else(|| DEFAULT_MAX_IDLE_POLL_INTERVAL_MS.max(self.poll_interval_ms()))
    }
}

/// Device-level controlled execution and signature settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedSecuritySettings {
    #[serde(default)]
    pub require_signature: bool,
    /// Explicit local opt-in permitting unsigned task execution when no
    /// organization signature policy has been synced yet (local development
    /// only). Defaults to `false` (fail closed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_unsigned_without_policy: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_keys: Vec<TrustedSigningKey>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capability_policies: BTreeMap<String, ExecutionSecurityPolicy>,
    /// Explicit opt-in for cloud organization policy as advisory input. When
    /// false, this device's policy is the sole execution authority.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_advisory_org_policy: bool,
    /// Local command-interception policy, editable by the device operator.
    #[serde(
        default,
        skip_serializing_if = "super::defense::CommandDefensePolicy::is_default"
    )]
    pub command_defense: super::defense::CommandDefensePolicy,
    /// Absolute local paths hidden from sandboxed task reads, typically
    /// sibling repositories outside the bound workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shielded_read_paths: Vec<String>,
}

pub(super) const DEFAULT_PUBLICATION_CREDENTIAL_ENV: &str = "MESHRIX_DEVICE_CREDENTIAL";

/// Opt-in settings for an operator-trusted post-task publisher.
/// Credentials belong in OS custody, not in the command, args, or env settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicationBridgeSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Required absolute executable path when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Fixed arguments passed without shell interpolation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Additional nonsecret child environment bindings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Child environment variable for the credential. Defaults to `MESHRIX_DEVICE_CREDENTIAL`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_env: Option<String>,
    /// Optional OS custody reference; otherwise use the enrolled device credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_custody_ref: Option<String>,
    /// Optional operator-configured deadline; absent means no deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl PublicationBridgeSettings {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub(super) fn credential_env(&self) -> &str {
        self.credential_env
            .as_deref()
            .unwrap_or(DEFAULT_PUBLICATION_CREDENTIAL_ENV)
    }
}

impl ManagedSecuritySettings {
    pub fn is_default(&self) -> bool {
        !self.require_signature
            && !self.allow_unsigned_without_policy
            && self.trusted_keys.is_empty()
            && self.capability_policies.is_empty()
            && !self.accept_advisory_org_policy
            && self.command_defense.is_default()
            && self.shielded_read_paths.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedCommandSpec {
    /// Capability id published to the organization.
    pub capability_id: String,
    pub label: String,
    /// Configured executable only — absolute or PATH-resolved by policy.
    pub executable: String,
    /// Fixed argv. Task input is never spliced into argv.
    #[serde(default)]
    pub argv: Vec<String>,
    /// Optional configured working directory.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// Explicit environment bindings only; no ambient or caller env.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Closed JSON Schema for task input, validated before launch. Defaults
    /// to a valid open object schema, not `null`.
    #[serde(default = "default_object_schema")]
    pub input_schema: serde_json::Value,
    pub revision: u64,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedAgentSpec {
    /// Capability id published to the organization.
    pub capability_id: String,
    /// Explicitly selected AwP profile id — never scanned or inferred.
    pub profile_id: String,
    pub label: String,
    pub revision: u64,
    #[serde(default)]
    pub enabled: bool,
}

/// Logical workspace declaration — the public id is published in the
/// catalog; `path` binds it to a local directory and never leaves the
/// device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedWorkspaceSpec {
    pub workspace_id: String,
    pub label: String,
    /// Local absolute directory bound to the public id — device-local.
    pub path: String,
    /// Optional opaque hint published alongside the declaration.
    #[serde(default)]
    pub hint: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedConfig {
    pub schema: String,
    /// Configured self-hosted origin, e.g. https://meshrix.example.org —
    /// immutable once set; another server requires an independent data root
    /// and registration.
    pub server_origin: String,
    /// Explicit development escape hatch: literal loopback-IP HTTP only.
    #[serde(default)]
    pub allow_insecure_loopback_http: bool,
    /// Optional PEM block of a private CA appended to native trust roots.
    #[serde(default)]
    pub private_ca_pem: Option<String>,
    /// Nonsecret per-registration custody reference for the device
    /// credential — unique per data root/origin binding.
    #[serde(default)]
    pub credential_ref: Option<String>,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Explicitly enabled command capabilities. Nothing is scanned or
    /// published automatically.
    #[serde(default)]
    pub commands: Vec<ManagedCommandSpec>,
    /// Explicitly enabled AwP profile capabilities.
    #[serde(default)]
    pub agent_profiles: Vec<ManagedAgentSpec>,
    /// Logical workspaces published to the organization. Task inputs
    /// reference `workspaceId`; this binding stays local.
    #[serde(default)]
    pub workspaces: Vec<ManagedWorkspaceSpec>,
    /// Maximum concurrent local executions; polling switches to
    /// control-only (batchSize 0) at capacity.
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// Long-poll wait hint in milliseconds.
    #[serde(default)]
    pub poll_wait_ms: Option<u64>,
    /// Lease heartbeat interval in milliseconds.
    #[serde(default)]
    pub heartbeat_ms: Option<u64>,
    /// Lease duration requested from the server in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_timeout_ms: Option<u64>,
    /// Minimum interval between best-effort streaming progress sends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_flush_ms: Option<u64>,
    /// Pending-outcome upload retry interval in milliseconds.
    #[serde(default)]
    pub upload_retry_ms: Option<u64>,
    /// Controlled execution, sandbox, approval and signature pins.
    #[serde(default, skip_serializing_if = "ManagedSecuritySettings::is_default")]
    pub security: ManagedSecuritySettings,
    /// Pull-only mailbox retention, polling and quarantine controls.
    #[serde(default, skip_serializing_if = "MailboxSettings::is_default")]
    pub mailbox: MailboxSettings,
    /// Opt-in local post-worker publication command.
    #[serde(default, skip_serializing_if = "PublicationBridgeSettings::is_default")]
    pub publication: PublicationBridgeSettings,
}

impl Default for ManagedConfig {
    fn default() -> Self {
        Self {
            schema: MANAGED_CONFIG_SCHEMA.to_string(),
            server_origin: String::new(),
            allow_insecure_loopback_http: false,
            private_ca_pem: None,
            credential_ref: None,
            endpoint_id: None,
            organization_id: None,
            tenant_id: None,
            commands: Vec::new(),
            agent_profiles: Vec::new(),
            workspaces: Vec::new(),
            concurrency: None,
            poll_wait_ms: None,
            heartbeat_ms: None,
            lease_timeout_ms: None,
            progress_flush_ms: None,
            upload_retry_ms: None,
            security: ManagedSecuritySettings::default(),
            mailbox: MailboxSettings::default(),
            publication: PublicationBridgeSettings::default(),
        }
    }
}

impl ManagedConfig {
    pub(super) fn account_portal_url(&self, code: &str) -> Result<String> {
        let url = parse_server_origin(&self.server_origin, self.allow_insecure_loopback_http)?;
        let origin = url.origin().ascii_serialization();
        // The hosted deployment splits the device API and portal across sibling
        // hosts. A self-hosted deployment serves both on its configured origin.
        let portal = if origin == DEFAULT_HOSTED_SERVER_ORIGIN {
            origin.replacen("://device.", "://account.", 1)
        } else {
            origin
        };
        Ok(format!("{portal}/account#entry={code}"))
    }

    /// Configured enrollment is all-or-none: endpoint, organization and
    /// tenant identities are either all present and nonempty or all absent.
    pub fn configured(&self) -> bool {
        self.endpoint_id.is_some() && self.organization_id.is_some() && self.tenant_id.is_some()
    }

    pub fn concurrency(&self) -> usize {
        self.concurrency.unwrap_or(2) as usize
    }

    pub fn poll_wait_ms(&self) -> u64 {
        self.poll_wait_ms.unwrap_or(DEFAULT_POLL_INTERVAL_MS)
    }

    pub fn heartbeat_ms(&self) -> u64 {
        self.heartbeat_ms.unwrap_or_else(|| {
            let lease_timeout = self.lease_timeout_ms();
            if lease_timeout < DEFAULT_LEASE_TIMEOUT_MS {
                DEFAULT_HEARTBEAT_MS.min((lease_timeout / 3).max(1_000))
            } else {
                DEFAULT_HEARTBEAT_MS
            }
        })
    }

    pub fn lease_timeout_ms(&self) -> u64 {
        self.lease_timeout_ms.unwrap_or(DEFAULT_LEASE_TIMEOUT_MS)
    }

    pub fn progress_flush_ms(&self) -> u64 {
        self.progress_flush_ms.unwrap_or(DEFAULT_PROGRESS_FLUSH_MS)
    }

    pub(super) fn idle_poll_intervals_ms(&self) -> (u64, u64) {
        // A pinned interval or short server wait also keeps the client-side
        // idle gaps short unless the operator explicitly raises their cap.
        let pinned = self
            .mailbox
            .poll_interval_ms
            .or(self.poll_wait_ms.map(|wait| {
                if wait == 0 {
                    MIN_POLL_INTERVAL_MS
                } else {
                    wait
                }
            }));
        let base = pinned.unwrap_or_else(|| self.mailbox.poll_interval_ms() / 2);
        let cap = self.mailbox.max_idle_poll_interval_ms();
        let cap = if pinned.is_some() && self.mailbox.max_idle_poll_interval_ms.is_none() {
            cap.min(base.saturating_mul(2))
        } else {
            cap
        };
        (base.min(cap), cap)
    }

    pub fn upload_retry_ms(&self) -> u64 {
        self.upload_retry_ms.unwrap_or(5_000)
    }

    pub fn capability_policy(&self, capability_id: &str) -> ExecutionSecurityPolicy {
        self.security
            .capability_policies
            .get(capability_id)
            .cloned()
            .unwrap_or_default()
    }
}

pub fn managed_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(MANAGED_DIR_NAME)
}

/// `None` means no per-user persistent directory could be resolved — the
/// caller must fail closed and require an explicit data directory rather
/// than trusting a shared or attacker-predictable location.
pub fn default_data_dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("ai", "meshrix", "entry")
        .map(|d| d.config_dir().to_path_buf())
        .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().join(".meshrix-entry")))
}

fn config_path(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join("managed.config.json")
}

/// The managed subtree's fixed directories must be real directories — a
/// pre-existing symlink/reparse component fails closed instead of being
/// followed. Per-task children are validated by their writers.
pub fn ensure_managed_root(data_dir: &Path) -> Result<()> {
    let root = managed_dir(data_dir);
    crate::private_fs::ensure_owned_dir(data_dir, &root.join("journal"))?;
    crate::private_fs::ensure_owned_dir(data_dir, &root.join("spool"))
}

pub fn load_managed_config(data_dir: &Path) -> Result<Option<ManagedConfig>> {
    let path = config_path(data_dir);
    use std::io::Read;
    let raw = match crate::private_fs::open_owned_file(&path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            if let Err(e) = file.read_to_end(&mut bytes) {
                return Err(entry_error(
                    "managed_config_read_failed",
                    "The managed configuration could not be read.",
                )
                .caused_by(e));
            }
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(entry_error(
                "managed_config_read_failed",
                "The managed configuration could not be read.",
            )
            .caused_by(e));
        }
    };
    let config: ManagedConfig = serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "managed_config_invalid",
            "The managed configuration is not valid.",
        )
        .caused_by(e)
    })?;
    validate_managed_config(&config)?;
    Ok(Some(config))
}

pub fn save_managed_config(data_dir: &Path, config: &ManagedConfig) -> Result<()> {
    validate_managed_config(config)?;
    // A persisted origin, credential reference or bound enrollment cannot
    // be changed in place — another server uses an independent data root.
    if let Some(existing) = load_managed_config(data_dir)? {
        if (!existing.server_origin.is_empty() && existing.server_origin != config.server_origin)
            || (existing.credential_ref.is_some()
                && existing.credential_ref != config.credential_ref)
            || (existing.configured()
                && (existing.endpoint_id != config.endpoint_id
                    || existing.organization_id != config.organization_id
                    || existing.tenant_id != config.tenant_id))
        {
            return Err(entry_error(
                "managed_config_immutable",
                "The managed origin, credential reference and enrollment cannot be changed in place.",
            ));
        }
    }
    let body = serde_json::to_vec_pretty(config).map_err(|e| {
        entry_error(
            "managed_config_write_failed",
            "The managed configuration could not be serialized.",
        )
        .caused_by(e)
    })?;
    crate::private_fs::private_write_atomic(&config_path(data_dir), &body).map_err(|e| {
        entry_error(
            "managed_config_write_failed",
            "The managed configuration could not be written.",
        )
        .caused_by(e)
    })
}

/// Set or confirm the configured origin. An existing origin cannot be
/// changed in place: another server requires an independent data root and
/// registration.
pub fn set_server_origin(config: &mut ManagedConfig, origin: &str) -> Result<()> {
    if !config.server_origin.is_empty() && config.server_origin != origin {
        return Err(entry_error(
            "managed_origin_immutable",
            "The managed server origin is already configured; use an independent data directory for a different server.",
        ));
    }
    config.server_origin = origin.to_string();
    if config.credential_ref.is_none() {
        config.credential_ref = Some(new_credential_ref());
    }
    validate_origin(&config.server_origin, config.allow_insecure_loopback_http)
}

fn new_credential_ref() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    format!(
        "{MANAGED_CREDENTIAL_REF_PREFIX}.{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// Origin policy shared by config and transport: a bare HTTPS origin (no
/// userinfo, path, query or fragment) is required; literal loopback-IP HTTP
/// exists only behind the explicit development flag.
pub fn validate_origin(origin: &str, allow_insecure_loopback_http: bool) -> Result<()> {
    parse_server_origin(origin, allow_insecure_loopback_http).map(|_| ())
}

fn parse_server_origin(origin: &str, allow_insecure_loopback_http: bool) -> Result<url::Url> {
    let invalid = || {
        entry_error(
            "managed_origin_invalid",
            "The managed server origin must be bare HTTPS, or literal loopback-IP HTTP behind the development flag.",
        )
    };
    let url = url::Url::parse(origin.trim()).map_err(|_| invalid())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(invalid());
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            // Literal loopback IP only — hostnames such as "localhost" do not
            // satisfy the development escape hatch.
            let literal_loopback = match url.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            if literal_loopback && allow_insecure_loopback_http {
                return Ok(url);
            }
            Err(invalid())
        }
        _ => Err(invalid()),
    }
}

/// Public bound check for runtime construction — load/save share it.
pub fn validate_config(config: &ManagedConfig) -> Result<()> {
    validate_managed_config(config)
}

fn validate_managed_config(config: &ManagedConfig) -> Result<()> {
    if config.schema != MANAGED_CONFIG_SCHEMA {
        return Err(entry_error(
            "managed_config_invalid",
            "The managed configuration schema is not current.",
        ));
    }
    if !config.server_origin.is_empty() {
        validate_origin(&config.server_origin, config.allow_insecure_loopback_http)?;
    }
    if let Some(reference) = &config.credential_ref {
        validate_custody_ref(reference)?;
    }
    let invalid = |detail: &str| {
        entry_error(
            "managed_config_invalid",
            format!("The managed configuration is not valid: {detail}."),
        )
    };
    if config.publication.enabled {
        super::publication::validate_settings(&config.publication).map_err(invalid)?;
    }
    if !(1..=8).contains(&config.concurrency()) {
        return Err(invalid("concurrency must be within 1..=8"));
    }
    if config.poll_wait_ms() > 60_000 {
        return Err(invalid("pollWaitMs must be within 0..=60000"));
    }
    if !(5_000..=300_000).contains(&config.lease_timeout_ms()) {
        return Err(invalid("leaseTimeoutMs must be within 5000..=300000"));
    }
    if config.progress_flush_ms() > 60_000 {
        return Err(invalid("progressFlushMs must be within 0..=60000"));
    }
    if config.heartbeat_ms() == 0 || config.upload_retry_ms() == 0 {
        return Err(invalid("heartbeat/retry intervals must be positive"));
    }
    if !(1..=4096).contains(&config.mailbox.max_retained_tasks) {
        return Err(invalid("mailbox maxRetainedTasks must be within 1..=4096"));
    }
    if let Some(interval) = config.mailbox.poll_interval_ms {
        if !(MIN_POLL_INTERVAL_MS..=MAX_POLL_INTERVAL_MS).contains(&interval) {
            return Err(invalid(
                "mailbox pollIntervalMs must be within 1000..=3600000",
            ));
        }
    }
    if config
        .mailbox
        .max_idle_poll_interval_ms
        .is_some_and(|interval| {
            !(config.mailbox.poll_interval_ms()..=MAX_POLL_INTERVAL_MS).contains(&interval)
        })
    {
        return Err(invalid(
            "mailbox maxIdlePollIntervalMs must be between pollIntervalMs and 3600000",
        ));
    }
    if config
        .security
        .shielded_read_paths
        .iter()
        .any(|path| path.is_empty() || path.contains('\0') || !Path::new(path).is_absolute())
    {
        return Err(invalid(
            "shieldedReadPaths must be nonempty absolute paths without NUL",
        ));
    }
    if config.commands.len() + config.agent_profiles.len() > 256 {
        return Err(invalid("at most 256 capabilities may be configured"));
    }
    // Enrolled endpoint identity is all-or-none: a partial registration is
    // invalid, and unconfigured stays startable-but-inert.
    let enrolled = [
        config.endpoint_id.as_deref(),
        config.organization_id.as_deref(),
        config.tenant_id.as_deref(),
    ];
    if enrolled.iter().any(|v| v.is_some()) && !enrolled.iter().all(|v| v.is_some()) {
        return Err(invalid(
            "enrollment requires endpoint, organization and tenant identities together",
        ));
    }
    if enrolled.iter().flatten().any(|v| v.is_empty()) {
        return Err(invalid("enrolled endpoint identities must be nonempty"));
    }
    let capability_id_ok = |id: &str| {
        let mut chars = id.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && chars.all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | ':' | '-')
            })
            && id.len() <= 128
    };
    let label_ok = |label: &str| !label.trim().is_empty() && label.encode_utf16().count() <= 160;
    let mut ids = std::collections::HashSet::new();
    for command in &config.commands {
        if command.capability_id.is_empty() || !ids.insert(command.capability_id.clone()) {
            return Err(invalid("capability identifiers must be unique"));
        }
        if !capability_id_ok(&command.capability_id) {
            return Err(invalid(
                "capability identifiers must be canonical bounded ids",
            ));
        }
        if !label_ok(&command.label) {
            return Err(invalid("capability labels must be nonblank and bounded"));
        }
        if command.revision == 0 || command.revision > 9_007_199_254_740_991 {
            return Err(invalid(
                "capability revisions must be positive safe integers",
            ));
        }
        if command.enabled {
            let executable = Path::new(&command.executable);
            if !executable.is_absolute() || command.executable.contains('\0') {
                return Err(invalid(
                    "enabled command executables must be absolute paths without NUL",
                ));
            }
            if command
                .argv
                .iter()
                .chain(command.env.values())
                .any(|v| v.contains('\0'))
                || command
                    .env
                    .keys()
                    .any(|k| k.is_empty() || k.contains('=') || k.contains('\0'))
            {
                return Err(invalid("argv/env values must not contain NUL and env keys must be nonempty without '='"));
            }
            if let Some(cwd) = &command.working_dir {
                let path = Path::new(cwd);
                if !path.is_absolute() || !path.is_dir() {
                    return Err(invalid(
                        "configured command working directories must be existing absolute paths",
                    ));
                }
            }
        }
        compile_managed_schema(&command.input_schema)?;
    }
    for profile in &config.agent_profiles {
        if profile.capability_id.is_empty() || !ids.insert(profile.capability_id.clone()) {
            return Err(invalid("capability identifiers must be unique"));
        }
        if !capability_id_ok(&profile.capability_id) {
            return Err(invalid(
                "capability identifiers must be canonical bounded ids",
            ));
        }
        if !label_ok(&profile.label) {
            return Err(invalid("capability labels must be nonblank and bounded"));
        }
        if profile.revision == 0 || profile.revision > 9_007_199_254_740_991 {
            return Err(invalid(
                "capability revisions must be positive safe integers",
            ));
        }
        if profile.enabled && profile.profile_id.trim().is_empty() {
            return Err(invalid(
                "enabled Agent profiles require an explicit profile id",
            ));
        }
    }
    let mut workspace_ids = std::collections::HashSet::new();
    if config.workspaces.len() > 256 {
        return Err(invalid("at most 256 workspaces may be configured"));
    }
    for workspace in &config.workspaces {
        if !capability_id_ok(&workspace.workspace_id)
            || !workspace_ids.insert(workspace.workspace_id.clone())
        {
            return Err(invalid(
                "workspace identifiers must be unique canonical bounded ids",
            ));
        }
        if !label_ok(&workspace.label) {
            return Err(invalid("workspace labels must be nonblank and bounded"));
        }
        let path = Path::new(&workspace.path);
        if !path.is_absolute() || !path.is_dir() {
            return Err(invalid(
                "configured workspace paths must be existing absolute directories",
            ));
        }
        if let Some(hint) = &workspace.hint {
            let encoded = serde_json::to_vec(hint)
                .map_err(|_| invalid("workspace hints must serialize as JSON"))?;
            if encoded.len() > 4 * 1024 {
                return Err(invalid("workspace hints are bounded to 4KiB"));
            }
        }
    }
    if config.security.trusted_keys.len() > 64 {
        return Err(invalid("at most 64 trusted signing keys may be configured"));
    }
    let mut key_ids = std::collections::HashSet::new();
    for key in &config.security.trusted_keys {
        if key.key_id.is_empty()
            || key.key_id.len() > 160
            || !key
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
            || !key_ids.insert(key.key_id.clone())
        {
            return Err(invalid(
                "trusted signing key identifiers must be unique and bounded",
            ));
        }
        parse_verifying_key(&key.public_key)?;
    }
    for cap_id in config.security.capability_policies.keys() {
        if !capability_id_ok(cap_id) {
            return Err(invalid(
                "security capability policy keys must be canonical capability ids",
            ));
        }
    }
    Ok(())
}

fn validate_custody_ref(reference: &str) -> Result<()> {
    // The managed prefix binding is required — otherwise the managed
    // resolver's prefix deny rule could be bypassed.
    let suffix = reference
        .strip_prefix(MANAGED_CREDENTIAL_REF_PREFIX)
        .and_then(|rest| rest.strip_prefix('.'));
    let Some(suffix) = suffix else {
        return Err(entry_error(
            "managed_config_invalid",
            "The managed credential reference must use the managed credential prefix.",
        ));
    };
    if suffix.is_empty() {
        return Err(entry_error(
            "managed_config_invalid",
            "The managed credential reference must use the managed credential prefix.",
        ));
    }
    let ok = reference.len() <= 128
        && reference
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && reference.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        });
    if ok {
        Ok(())
    } else {
        Err(entry_error(
            "managed_config_invalid",
            "The managed credential reference is not a valid custody reference.",
        ))
    }
}

/// Mint and durably store the opaque device credential before enrollment
/// under the config's per-registration reference. The conditional-insert
/// winner is read back: an existing credential is preserved, never
/// overwritten or deleted.
pub fn device_credential(config: &ManagedConfig, custody: &dyn CustodyAdapter) -> Result<String> {
    let reference = config.credential_ref.as_deref().ok_or_else(|| {
        entry_error(
            "managed_credential_ref_missing",
            "The managed credential reference is not configured.",
        )
    })?;
    if let Some(existing) = load_credential(custody, reference)? {
        return Ok(existing);
    }
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    let candidate = format!(
        "mdc_{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    custody
        .store_secret_if_absent(reference, candidate.as_bytes())
        .map_err(|e| {
            entry_error(
                "managed_credential_store_failed",
                "The managed device credential could not be stored.",
            )
            .caused_by(e)
        })?;
    // Read the actual winner after conditional insert — a concurrent
    // registration that arrived first owns the bound credential.
    load_credential(custody, reference)?.ok_or_else(|| {
        entry_error(
            "managed_credential_store_failed",
            "The managed device credential could not be read after insert.",
        )
    })
}

fn load_credential(custody: &dyn CustodyAdapter, reference: &str) -> Result<Option<String>> {
    let raw = custody.load_secret(reference).map_err(|e| {
        entry_error(
            "managed_credential_load_failed",
            "The managed device credential could not be loaded.",
        )
        .caused_by(e)
    })?;
    match raw {
        None => Ok(None),
        Some(bytes) => {
            let value = String::from_utf8(bytes).map_err(|_| {
                entry_error(
                    "managed_credential_invalid",
                    "The managed device credential in custody is not valid.",
                )
            })?;
            if !device_credential_ok(&value) {
                return Err(entry_error(
                    "managed_credential_invalid",
                    "The managed device credential in custody is not valid.",
                ));
            }
            Ok(Some(value))
        }
    }
}

pub fn select_managed_custody(
    data_dir: &Path,
    wrap_secret: Option<[u8; 32]>,
) -> Result<Box<dyn CustodyAdapter>> {
    let preference = match wrap_secret {
        Some(_) => CustodyPreference::File,
        None => CustodyPreference::Auto,
    };
    select_custody_adapter(CustodyOptions {
        preference,
        file: wrap_secret.map(|secret| crate::custody::FileCustodyConfig {
            data_dir: managed_dir(data_dir),
            wrap_secret: secret,
        }),
    })
}
