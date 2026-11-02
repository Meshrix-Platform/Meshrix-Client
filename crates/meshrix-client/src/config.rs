//! Configuration the embedder supplies; nothing here reaches for ambient
//! process state.

use std::path::PathBuf;
use std::time::Duration;

use meshrix_entry_core::custody::{
    select_custody_adapter, CustodyAdapter, CustodyOptions, CustodyPreference, FileCustodyConfig,
};
use meshrix_entry_core::error::Result;

/// Filesystem custody parameters for headless deployments: secrets sealed
/// under `data_dir` with the caller-supplied 32-byte wrap secret.
#[derive(Debug, Clone)]
pub struct FileCustody {
    pub data_dir: PathBuf,
    pub wrap_secret: [u8; 32],
}

/// Where device keys and relay credentials live.
#[derive(Debug, Clone)]
pub enum CustodyChoice {
    /// The platform adapter only (macOS Keychain, Windows DPAPI). Fails on
    /// platforms without an OS adapter.
    Os,
    /// Prefer the platform adapter; fall back to sealed files when one is
    /// configured or when no OS adapter exists.
    Auto { file: Option<FileCustody> },
    /// Sealed files only — the headless-worker choice. `wrap_secret` never
    /// leaves the caller; the adapter receives it by value.
    File(FileCustody),
}

impl CustodyChoice {
    pub(crate) fn select(&self) -> Result<Box<dyn CustodyAdapter>> {
        let options = match self {
            CustodyChoice::Os => CustodyOptions {
                preference: CustodyPreference::Os,
                file: None,
            },
            CustodyChoice::Auto { file } => CustodyOptions {
                preference: CustodyPreference::Auto,
                file: file.clone().map(Into::into),
            },
            CustodyChoice::File(file) => CustodyOptions {
                preference: CustodyPreference::File,
                file: Some(file.clone().into()),
            },
        };
        select_custody_adapter(options)
    }
}

impl From<FileCustody> for FileCustodyConfig {
    fn from(value: FileCustody) -> Self {
        FileCustodyConfig {
            data_dir: value.data_dir,
            wrap_secret: value.wrap_secret,
        }
    }
}

/// Everything `open` needs to admit this device into its endpoint session.
/// The fields mirror the enrollment record a registration ceremony returns;
/// the SDK persists none of them — reload the same config on restart.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Relay base the endpoint advertised (ws(s) URL or https base).
    pub relay_service: String,
    pub tenant_id: String,
    pub route_id: String,
    /// Device id as enrolled — must match the custody-held key.
    pub device_id: String,
    /// Admission mode the endpoint issued (`"personal"`/`"enterprise"`).
    pub mode: String,
    pub admission_generation: u64,
    pub revocation_revision: u64,
    /// Endpoint SPKI pin the relay channel enforces.
    pub endpoint_spki_pin: String,
    /// Principal ref the endpoint binds operation queries to.
    pub endpoint_principal_ref: String,
    /// Custody ref holding the relay bearer credential.
    pub relay_credential_ref: String,
    pub custody: CustodyChoice,
    /// Loopback-plaintext escape hatch for local fixtures only.
    pub allow_insecure_loopback: bool,
    /// `None` keeps the core default for each budget.
    pub connect_timeout: Option<Duration>,
    pub request_timeout: Option<Duration>,
    pub operation_query_timeout: Option<Duration>,
}
