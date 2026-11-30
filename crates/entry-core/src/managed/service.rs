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

pub struct LoginPrompt {
    pub url: String,
    pub code: String,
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

    /// Shared custody, single owner, result polling and durable identity for both user interfaces.
    pub async fn login(
        &self,
        custody: &dyn CustodyAdapter,
        organization: &str,
        capability: &str,
        label: &str,
        prompt: impl FnOnce(LoginPrompt),
    ) -> Result<ManagedEnrollReceipt> {
        use super::transport::DeviceCodeState;
        let invalid = || {
            entry_error(
                "managed_response_invalid",
                "Unexpected enrollment response.",
            )
        };
        let _owner = self.config_lock()?;
        let mut config = self.config()?.unwrap_or_default();
        if config.server_origin.is_empty() {
            super::config::set_server_origin(&mut config, "https://device.meshrix.io")?;
            save_managed_config(&self.data_dir, &config)?;
        }
        let portal = if config.server_origin == "https://device.meshrix.io" {
            "https://account.meshrix.io"
        } else if config.allow_insecure_loopback_http && config.server_origin.starts_with("http://")
        {
            super::config::validate_origin(&config.server_origin, true)?;
            config.server_origin.as_str()
        } else {
            return Err(entry_error(
                "managed_origin_invalid",
                "Use a separate data directory for the hosted device service.",
            ));
        };
        if config
            .organization_id
            .as_deref()
            .is_some_and(|id| id != organization)
        {
            return Err(entry_error(
                "managed_organization_mismatch",
                "This device belongs to another organization.",
            ));
        }
        let credential = device_credential(&config, custody)?;
        let transport = self.transport(&config, None)?;
        let first = transport
            .begin_device_login(&credential, organization, capability, label)
            .await?;
        let mut state = first;
        let mut pending_id = None;
        if !matches!(state, DeviceCodeState::Enrolled { .. }) {
            let DeviceCodeState::Pending {
                request_id: Some(id),
                user_code: Some(code),
            } = state
            else {
                return Err(invalid());
            };
            if !valid_endpoint(&id) || !valid_short_code(&code) {
                return Err(invalid());
            }
            prompt(LoginPrompt {
                url: format!("{portal}/account#entry={code}"),
                code,
            });
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                match transport.poll_device_login(&credential, &id).await {
                    Ok(DeviceCodeState::Expired) => {
                        return Err(entry_error(
                            "managed_login_expired",
                            "The login expired or was replaced. Start again.",
                        ))
                    }
                    Ok(DeviceCodeState::Pending {
                        request_id: None,
                        user_code: None,
                    }) => continue,
                    Ok(result) => {
                        state = result;
                        break;
                    }
                    Err(e) if e.code == "managed_transport_unavailable" => continue,
                    Err(e) => return Err(e),
                }
            }
            pending_id = Some(id);
        }
        let receipt =
            self.persist_enrollment(config, state, Some(organization), pending_id.as_deref())?;
        // Persist first. If the acknowledgement is lost, only this device can
        // redeem the remaining proof, and it expires at the service.
        let _ = transport
            .acknowledge_login(&credential, &receipt.endpoint_id)
            .await;
        Ok(receipt)
    }

    pub async fn finish_login(
        &self,
        custody: &dyn CustodyAdapter,
        code: &str,
    ) -> Result<ManagedEnrollReceipt> {
        let _owner = self.config_lock()?;
        let config = self.config()?.ok_or_else(|| {
            entry_error(
                "managed_login_missing",
                "Use the profile that initiated the login.",
            )
        })?;
        let normalized = code.trim().to_ascii_uppercase();
        if !valid_short_code(&normalized) {
            return Err(entry_error(
                "managed_completion_invalid",
                "Expected a completion code in XXXX-XXXX form.",
            ));
        }
        let credential = device_credential(&config, custody)?;
        let state = self
            .transport(&config, None)?
            .redeem_completion(&credential, &normalized)
            .await?;
        self.persist_enrollment(config, state, None, None)
    }

    fn persist_enrollment(
        &self,
        mut config: ManagedConfig,
        state: super::transport::DeviceCodeState,
        organization: Option<&str>,
        pending_id: Option<&str>,
    ) -> Result<ManagedEnrollReceipt> {
        let super::transport::DeviceCodeState::Enrolled {
            endpoint_id,
            organization_id,
            tenant_id,
        } = state
        else {
            return Err(entry_error(
                "managed_response_invalid",
                "Enrollment was not confirmed.",
            ));
        };
        if !valid_endpoint(&endpoint_id)
            || !organization_id.starts_with("org_")
            || organization.is_some_and(|org| org != organization_id)
            || tenant_id != format!("organization:{organization_id}")
            || pending_id.is_some_and(|id| id != endpoint_id)
            || config
                .endpoint_id
                .as_ref()
                .is_some_and(|id| id != &endpoint_id)
            || config
                .organization_id
                .as_ref()
                .is_some_and(|org| org != &organization_id)
        {
            return Err(entry_error(
                "managed_response_invalid",
                "Unexpected organization or endpoint identity.",
            ));
        }
        config.endpoint_id = Some(endpoint_id.clone());
        config.organization_id = Some(organization_id.clone());
        config.tenant_id = Some(tenant_id);
        save_managed_config(&self.data_dir, &config)?;
        Ok(ManagedEnrollReceipt {
            endpoint_id,
            organization_id,
            state: super::wire::ManagedEndpointState::Active,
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

fn valid_endpoint(id: &str) -> bool {
    id.strip_prefix("ep_").is_some_and(|v| {
        v.len() == 36
            && v.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
                }
            })
    })
}

fn valid_short_code(code: &str) -> bool {
    code.len() == 9
        && code.bytes().enumerate().all(|(i, b)| {
            if i == 4 {
                b == b'-'
            } else {
                b.is_ascii_uppercase() || b.is_ascii_digit()
            }
        })
}
