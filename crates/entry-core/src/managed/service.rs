//! The single local managed service the device GUI and CLI both drive:
//! enrollment, capability configuration, durable task visibility and
//! exclusive runtime ownership. Read-only views never take the owner
//! lock — a runtime running elsewhere still serves status and task
//! inspection. Mutations and execution serialize under the same owner
//! identity.

use std::path::{Path, PathBuf};

use crate::custody::lock::KernelFileLock;
use crate::custody::CustodyAdapter;
use crate::error::{entry_error, Result};

use super::config::{
    device_credential, ensure_managed_root, load_managed_config, managed_dir, save_managed_config,
    ManagedConfig,
};
use super::journal::{self, ManagedJournalRecord};
use super::runtime::{
    published_capabilities, ManagedOutputChunk, ManagedOutputStream, ManagedRuntime,
};
use super::transport::ManagedTransport;

/// Aggregated device status for UI surfaces — derived from the durable
/// config and journal, never from a second runtime.
#[derive(Debug, Clone)]
pub struct ManagedServiceStatus {
    /// `unconfigured` before init, `configured` after init, `enrolled`
    /// once bound to an organization endpoint.
    pub state: String,
    pub server_origin: String,
    pub endpoint_id: Option<String>,
    pub organization_id: Option<String>,
    pub tenant_id: Option<String>,
    /// A managed runtime currently owns this device state.
    pub running: bool,
    pub published_capabilities: Vec<String>,
    /// Journal task counts by durable state.
    pub tasks_accepted: usize,
    pub tasks_launched: usize,
    pub tasks_resolved: usize,
    pub tasks_uploaded: usize,
}

/// Enrollment receipt — carries no credential material.
#[derive(Debug, Clone)]
pub struct ManagedEnrollReceipt {
    pub endpoint_id: String,
    pub organization_id: String,
    pub state: super::wire::ManagedEndpointState,
}

pub struct ManagedService {
    data_dir: PathBuf,
}

impl ManagedService {
    /// Open the service root — no ownership or mutation; a running
    /// runtime elsewhere does not block read surfaces.
    pub fn open(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn config(&self) -> Result<Option<ManagedConfig>> {
        load_managed_config(&self.data_dir)
    }

    /// Save configuration behind the owner lock — mutation never runs
    /// beside a live runtime.
    pub fn save_config(&self, config: &ManagedConfig) -> Result<()> {
        let _owner = self.config_lock()?;
        save_managed_config(&self.data_dir, config)
    }

    /// Read-only status for UI surfaces — safe while a runtime owns the
    /// device state elsewhere.
    pub fn status(&self) -> Result<ManagedServiceStatus> {
        let config = self.config()?;
        let records = journal::list_records(&self.data_dir).unwrap_or_default();
        let count = |state: &str| records.iter().filter(|r| r.state == state).count();
        Ok(match config {
            None => ManagedServiceStatus {
                state: "unconfigured".to_string(),
                server_origin: String::new(),
                endpoint_id: None,
                organization_id: None,
                tenant_id: None,
                running: false,
                published_capabilities: Vec::new(),
                tasks_accepted: count("accepted"),
                tasks_launched: count("launched"),
                tasks_resolved: count("resolved"),
                tasks_uploaded: count("uploaded"),
            },
            Some(config) => ManagedServiceStatus {
                state: if config.configured() {
                    "enrolled"
                } else {
                    "configured"
                }
                .to_string(),
                published_capabilities: published_capabilities(&config)
                    .iter()
                    .map(|cap| cap.capability_id.clone())
                    .collect(),
                running: self.runtime_running()?,
                server_origin: config.server_origin,
                endpoint_id: config.endpoint_id,
                organization_id: config.organization_id,
                tenant_id: config.tenant_id,
                tasks_accepted: count("accepted"),
                tasks_launched: count("launched"),
                tasks_resolved: count("resolved"),
                tasks_uploaded: count("uploaded"),
            },
        })
    }

    /// Enroll this device against the configured origin — the credential
    /// is minted and stored durably before the bind; the receipt never
    /// carries credential material.
    pub async fn enroll(
        &self,
        custody: &dyn CustodyAdapter,
        token: &str,
    ) -> Result<ManagedEnrollReceipt> {
        let _owner = self.config_lock()?;
        let mut config = self.config()?.ok_or_else(|| {
            entry_error(
                "managed_not_configured",
                "The managed origin must be configured before enrollment.",
            )
        })?;
        let credential = device_credential(&config, custody)?;
        let transport = self.transport(&config, None)?;
        let response = transport
            .enroll(token, &credential, &published_capabilities(&config))
            .await?;
        config.endpoint_id = Some(response.device.endpoint_id.clone());
        config.organization_id = Some(response.device.organization_id.clone());
        config.tenant_id = Some(response.device.tenant_id.clone());
        save_managed_config(&self.data_dir, &config)?;
        Ok(ManagedEnrollReceipt {
            endpoint_id: response.endpoint.endpoint_id,
            organization_id: response.endpoint.organization_id,
            state: response.endpoint.state,
        })
    }

    /// Durable task records for inspection — newest first for UIs.
    pub fn tasks(&self) -> Result<Vec<ManagedJournalRecord>> {
        let mut records = journal::list_records(&self.data_dir)?;
        records.reverse();
        Ok(records)
    }

    /// Bounded output chunk for one known task — task ownership is
    /// verified inside the reader.
    pub fn task_output(
        &self,
        task_id: &str,
        stream: ManagedOutputStream,
        offset: u64,
        max_bytes: usize,
    ) -> Result<ManagedOutputChunk> {
        super::runtime::read_task_output(&self.data_dir, task_id, stream, offset, max_bytes)
    }

    /// True while a managed runtime owns this device state. The probe
    /// takes and immediately releases the owner identity — the artifact
    /// it leaves is the ordinary runtime lock file.
    pub fn runtime_running(&self) -> Result<bool> {
        ensure_managed_root(&self.data_dir)?;
        Ok(
            KernelFileLock::try_acquire(&managed_dir(&self.data_dir), "runtime.owner.lock")?
                .is_none(),
        )
    }

    /// The runtime for this service root — the kernel owner lock inside
    /// refuses a second owner, so a UI and a daemon can never execute
    /// the same device state concurrently.
    pub fn runtime(&self, config: &ManagedConfig, credential: &str) -> Result<ManagedRuntime> {
        if config.allow_insecure_loopback_http {
            ManagedRuntime::new_development(&self.data_dir, config.clone(), credential)
        } else {
            ManagedRuntime::new(&self.data_dir, config.clone(), credential)
        }
    }

    /// Transport honoring the config's development flag — enrollment and
    /// runtime both resolve through the same constructor choice.
    pub fn transport(
        &self,
        config: &ManagedConfig,
        credential: Option<&str>,
    ) -> Result<ManagedTransport> {
        if config.allow_insecure_loopback_http {
            ManagedTransport::new_development(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )
        } else {
            ManagedTransport::new(
                &config.server_origin,
                credential,
                config.private_ca_pem.as_deref(),
            )
        }
    }

    /// Current host OS sandbox capability and protected self-escalation paths.
    pub fn sandbox_posture(&self) -> crate::sandbox::SandboxPostureReport {
        crate::sandbox::probe_sandbox_posture()
    }

    /// Cached organization signature policy sheet stored on this device.
    pub fn signature_policy(&self) -> Result<Option<serde_json::Value>> {
        super::signature::load_signature_policy(&self.data_dir)
    }

    /// Fetch the organization's `signaturePolicy` sheet using the device
    /// credential and persist it atomically under `managed/signature-policy.json`.
    pub async fn sync_signature_policy(
        &self,
        custody: &dyn CustodyAdapter,
    ) -> Result<Option<serde_json::Value>> {
        let config = self.config()?.ok_or_else(|| {
            entry_error(
                "managed_not_configured",
                "The managed origin must be configured before syncing policy.",
            )
        })?;
        if !config.configured() {
            return Err(entry_error(
                "managed_not_enrolled",
                "The managed device must be enrolled before syncing policy.",
            ));
        }
        let credential = device_credential(&config, custody)?;
        let transport = self.transport(&config, Some(&credential))?;
        let response = transport.signature_policy().await?;
        super::signature::save_signature_policy(&self.data_dir, response.policy.as_ref())?;
        Ok(response.policy)
    }

    /// Configuration/registration mutation serializes under the same
    /// runtime owner identity — a held lock refuses mutation rather than
    /// waiting behind a running service.
    fn config_lock(&self) -> Result<KernelFileLock> {
        ensure_managed_root(&self.data_dir)?;
        KernelFileLock::try_acquire(&managed_dir(&self.data_dir), "runtime.owner.lock")?.ok_or_else(
            || {
                entry_error(
                    "managed_runtime_busy",
                    "Another managed runtime already owns this device state.",
                )
            },
        )
    }
}
