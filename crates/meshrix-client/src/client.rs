//! The session-bearing client. One `MeshrixClient` owns one endpoint
//! session; embedders that talk to several endpoints hold one each.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use meshrix_entry_core::cert::device_certificate_for_keypair;
use meshrix_entry_core::custody::CustodyAdapter;
use meshrix_entry_core::error::{entry_error, Result};
use meshrix_entry_core::identity::load_device_keypair;
use meshrix_entry_core::keys::{ed25519_pkcs8_der, random_bytes};
use meshrix_entry_core::relay::address::relay_session_url;
use meshrix_entry_core::relay::entry::{
    EntrySession, EntrySessionEvent, EntrySessionOptions, InnerTlsOptions, SessionStateView,
};
use meshrix_entry_core::wire::session::RelayAdmission;
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::config::ClientConfig;

const INNER_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(15_000);
const MAX_METHOD_LEN: usize = 128;

/// An open governed-operation channel for one enrolled device.
///
/// `invoke` is the whole business surface: operation names and payloads
/// belong to the embedder; transport, admission, correlation and recovery
/// stay inside the session.
pub struct MeshrixClient {
    custody: Box<dyn CustodyAdapter>,
    config: ClientConfig,
    session: EntrySession,
    request_seq: AtomicU64,
}

impl MeshrixClient {
    /// Admit the enrolled device described by `config` and open its
    /// endpoint session. Fails closed: missing custody material, a
    /// mismatched SPKI pin or endpoint refusal all return before any
    /// operation can be attempted.
    pub async fn open(config: ClientConfig) -> Result<Self> {
        let custody = config.custody.select()?;
        let keypair =
            load_device_keypair(&*custody, None, &config.device_id)?.ok_or_else(|| {
                entry_error(
                    "custody_unavailable",
                    "The enrolled device key is not in custody.",
                )
            })?;
        let cert_der = device_certificate_for_keypair(&keypair)?.cert_der;
        let key_der = ed25519_pkcs8_der(&keypair.signing_key);
        let bearer_bytes = custody
            .load_secret(&config.relay_credential_ref)?
            .ok_or_else(|| {
                entry_error(
                    "custody_unavailable",
                    "The relay bearer credential is not in custody.",
                )
            })?;
        let bearer = String::from_utf8(bearer_bytes).map_err(|_| {
            entry_error(
                "custody_unavailable",
                "The relay bearer credential is unreadable.",
            )
        })?;
        let url = relay_session_url(
            &config.relay_service,
            &config.tenant_id,
            &config.route_id,
            config.allow_insecure_loopback,
        )?;
        let mut options = EntrySessionOptions::forward(
            url,
            RelayAdmission {
                tenant_id: config.tenant_id.clone(),
                device_id: config.device_id.clone(),
                route_id: config.route_id.clone(),
                role: "entry".into(),
                mode: config.mode.clone(),
                admission_generation: config.admission_generation,
                revocation_revision: config.revocation_revision,
            },
            InnerTlsOptions {
                cert_der,
                key_der,
                pinned_peer_spki: vec![config.endpoint_spki_pin.clone()],
                handshake_timeout: INNER_TLS_HANDSHAKE_TIMEOUT,
            },
        );
        options.allow_insecure_loopback = config.allow_insecure_loopback;
        options.headers = vec![("authorization".into(), format!("Bearer {bearer}"))];
        options.operation_principal = Some((
            config.endpoint_principal_ref.clone(),
            config.admission_generation,
        ));
        if let Some(timeout) = config.connect_timeout {
            options.connect_timeout = Some(timeout);
        }
        if let Some(timeout) = config.request_timeout {
            options.request_timeout = Some(timeout);
        }
        if let Some(timeout) = config.operation_query_timeout {
            options.operation_query_timeout = timeout;
        }
        let session = EntrySession::connect(options).await?;
        Ok(Self {
            custody,
            config,
            session,
            request_seq: AtomicU64::new(0),
        })
    }

    /// Invoke one governed operation. `method` is caller-owned
    /// (`"release.intent"`, `"meshrix/pairing/grant_catalog"`, …) and
    /// passed through verbatim; the SDK only mints a correlation id and
    /// bounds its length. Resolves with the endpoint's `outcome` value —
    /// `null` and `unknown`-effect errors both surface to the caller.
    pub async fn invoke(&self, method: &str, params: Value) -> Result<Value> {
        if method.is_empty()
            || method.len() > MAX_METHOD_LEN
            || !method
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
        {
            return Err(entry_error(
                "invoke_method_invalid",
                "Operation names are non-empty ASCII identifiers (≤128 chars, `. _ : / -` allowed).",
            ));
        }
        let id = format!(
            "sdk.{}.{}",
            self.request_seq.fetch_add(1, Ordering::Relaxed),
            hex_suffix()
        );
        self.session
            .request(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            }))
            .await
    }

    /// The endpoint ledger's own record for `operation_id` — call after a
    /// reconnect or an `unknown`-effect error instead of re-invoking
    /// blindly.
    pub async fn query(&self, operation_id: &str) -> Result<Value> {
        self.session.query_operation(operation_id).await
    }

    /// Rebuild the session after a transport loss. Pass the endpoint's
    /// latest revocation revision when one was observed.
    pub async fn reconnect(&self, revocation_revision: Option<u64>) -> Result<()> {
        self.session.reconnect(revocation_revision).await
    }

    /// Live session snapshot (route reachability, channel state).
    pub fn state(&self) -> SessionStateView {
        self.session.state()
    }

    /// Route reachable AND inner channel live — safe to dispatch work.
    pub fn accepts_new_work(&self) -> bool {
        self.session.accepts_new_work()
    }

    /// Session lifecycle events for embedders that surface state.
    pub fn events(&self) -> watch::Receiver<EntrySessionEvent> {
        self.session.events()
    }

    /// The device id this client connects as.
    pub fn device_id(&self) -> &str {
        &self.config.device_id
    }

    /// Custody handle for embedders that hold further credentials under
    /// the same backend (scoped refs only — the SDK never exposes raw
    /// key material).
    pub fn custody(&self) -> &dyn CustodyAdapter {
        &*self.custody
    }

    /// Best-effort close; pending requests settle by dispatch evidence.
    pub fn close(&self, reason: &str) {
        self.session.close(reason)
    }
}

fn hex_suffix() -> String {
    random_bytes(16)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
