//! Managed endpoint transport: outbound HTTPS JSON requests to the
//! configured self-hosted origin with native certificate verification, an
//! optional explicit private CA appended to those roots, redirects disabled,
//! and literal loopback-IP HTTP only behind the development flag. All calls
//! are `ureq` blocking I/O independently scheduled on `spawn_blocking`, so
//! transport never stalls the control or execution lanes.

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::json;

use crate::error::{entry_error, Result};

use super::config::validate_origin;
use super::wire::{
    ManagedEnrollResponse, ManagedErrorBody, ManagedPermissionCreated, ManagedPollRequest,
    ManagedPollResponse, ManagedSignaturePolicyResponse, ManagedStartResponse, ManagedTaskOutcome,
    DEVICE_CREDENTIAL_HEADER,
};

#[derive(serde::Deserialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum DeviceCodeState {
    Pending {
        request_id: Option<String>,
        user_code: Option<String>,
    },
    Enrolled {
        endpoint_id: String,
        organization_id: String,
        tenant_id: String,
    },
    Expired,
}

#[derive(Clone)]
pub struct ManagedTransport {
    origin: String,
    agent: ureq::Agent,
    device_credential: Option<String>,
    wake_config: super::wake::WakeConfig,
}

impl ManagedTransport {
    pub fn new(
        origin: &str,
        device_credential: Option<&str>,
        private_ca_pem: Option<&str>,
    ) -> Result<Self> {
        // Bare HTTPS origin is required in the constructor itself; loopback
        // development HTTP arrives here only through `new_development`.
        validate_origin(origin, false)?;
        Self::build(origin, device_credential, private_ca_pem, false)
    }

    /// Loopback development transport — caller must have already proven the
    /// explicit development flag before reaching here.
    pub fn new_development(
        origin: &str,
        device_credential: Option<&str>,
        private_ca_pem: Option<&str>,
    ) -> Result<Self> {
        validate_origin(origin, true)?;
        Self::build(origin, device_credential, private_ca_pem, true)
    }

    fn build(
        origin: &str,
        device_credential: Option<&str>,
        private_ca_pem: Option<&str>,
        allow_loopback_http: bool,
    ) -> Result<Self> {
        let mut certs: Vec<ureq::tls::Certificate<'static>> =
            rustls_native_certs::load_native_certs()
                .certs
                .iter()
                .map(|cert| ureq::tls::Certificate::from_der(cert.as_ref()).to_owned())
                .collect();
        if let Some(pem) = private_ca_pem {
            certs.push(
                ureq::tls::Certificate::from_pem(pem.as_bytes()).map_err(|e| {
                    entry_error(
                        "managed_tls_ca_invalid",
                        "The managed private CA could not be parsed.",
                    )
                    .caused_by(e)
                })?,
            );
        }
        let tls_config = super::wake::build_tls_config(private_ca_pem)?;
        let clean_origin = origin.trim_end_matches('/').to_string();
        let credential_owned = device_credential.map(str::to_string);
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(certs.into())
                    .build(),
            )
            .build()
            .into();
        Ok(Self {
            origin: clean_origin.clone(),
            agent,
            device_credential: credential_owned.clone(),
            wake_config: super::wake::WakeConfig {
                origin: clean_origin,
                device_credential: credential_owned,
                tls_config,
                allow_loopback_http,
            },
        })
    }

    pub(super) fn device_credential(&self) -> Option<&str> {
        self.device_credential.as_deref()
    }

    async fn send<T: Serialize + Send + 'static, R: DeserializeOwned + Send + 'static>(
        &self,
        route: &'static str,
        body: T,
    ) -> Result<R> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.send_blocking(route, &body))
            .await
            .map_err(|e| {
                entry_error(
                    "managed_transport_failed",
                    "The managed endpoint request failed.",
                )
                .caused_by(e)
            })?
    }

    fn send_blocking<T: Serialize, R: DeserializeOwned>(&self, route: &str, body: &T) -> Result<R> {
        let request = self
            .agent
            .post(&format!("{}{}", self.origin, route))
            .header("accept", "application/json")
            .header("cache-control", "no-store")
            .header("content-type", "application/json");
        // Device credentials travel in exactly one header — never in
        // URLs, query strings, logs or request bodies.
        let request = match &self.device_credential {
            Some(credential) => request.header(DEVICE_CREDENTIAL_HEADER, credential),
            None => request,
        };
        let mut response = request.send_json(body).map_err(|e| {
            entry_error(
                "managed_transport_unavailable",
                "The managed endpoint request failed.",
            )
            .caused_by(e)
        })?;
        if !(200..300).contains(&response.status().as_u16()) {
            let status = response.status().as_u16();
            let parsed: ManagedErrorBody =
                response.body_mut().read_json().unwrap_or(ManagedErrorBody {
                    ok: None,
                    error: None,
                    code: None,
                });
            // Transient pressure (429/5xx) is a retryable failed control
            // operation with a stable public code — never user cancellation
            // and never raw status diagnostics. Definitive server domain
            // codes pass through unchanged.
            if status == 429 || status >= 500 {
                return Err(entry_error(
                    "managed_transport_unavailable",
                    "The managed endpoint service is temporarily unavailable.",
                ));
            }
            return Err(entry_error(
                parsed
                    .code
                    .unwrap_or_else(|| format!("managed_request_denied_{}", status)),
                parsed
                    .error
                    .unwrap_or_else(|| "The managed endpoint request was denied.".to_string()),
            ));
        }
        response.body_mut().read_json().map_err(|e| {
            entry_error(
                "managed_response_invalid",
                "The managed endpoint response is not valid.",
            )
            .caused_by(e)
        })
    }

    pub async fn begin_device_login(
        &self,
        credential: &str,
        organization: &str,
        capability: &str,
        label: &str,
    ) -> Result<DeviceCodeState> {
        self.send("/api/endpoints/enroll", json!({
            "action":"startDeviceCode", "deviceCredential":credential, "organizationId":organization,
            "capabilityId":capability, "label":label
        })).await
    }

    pub async fn redeem_completion(&self, credential: &str, code: &str) -> Result<DeviceCodeState> {
        self.send("/api/endpoints/enroll",json!({"action":"finishDeviceLogin","deviceCredential":credential,"completionCode":code})).await
    }

    pub async fn acknowledge_login(&self, credential: &str, id: &str) -> Result<()> {
        #[derive(serde::Deserialize)]
        struct Ack {
            acknowledged: bool,
        }
        let result: Ack = self
            .send(
                "/api/endpoints/enroll",
                json!({"action":"ackDeviceLogin","deviceCredential":credential,"requestId":id}),
            )
            .await?;
        if !result.acknowledged {
            return Err(entry_error(
                "managed_ack_invalid",
                "Invalid enrollment acknowledgement",
            ));
        }
        Ok(())
    }

    pub async fn poll_device_login(
        &self,
        credential: &str,
        request_id: &str,
    ) -> Result<DeviceCodeState> {
        self.send(
            "/api/endpoints/enroll",
            json!({
                "action":"pollDeviceCode", "deviceCredential":credential, "requestId":request_id
            }),
        )
        .await
    }

    pub async fn enroll(
        &self,
        enrollment_token: &str,
        device_credential: &str,
        capabilities: &[super::wire::ManagedCapability],
    ) -> Result<ManagedEnrollResponse> {
        let response: ManagedEnrollResponse = self
            .send(
                "/api/endpoints/enroll",
                json!({
                    "enrollmentToken": enrollment_token,
                    "deviceCredential": device_credential,
                    "capabilities": capabilities,
                }),
            )
            .await?;
        if response.protocol != super::wire::MANAGED_ENDPOINT_PROTOCOL {
            return Err(entry_error(
                "managed_response_invalid",
                "The managed enrollment response uses an unsupported protocol.",
            ));
        }
        if response.endpoint.state != super::wire::ManagedEndpointState::Active {
            return Err(entry_error(
                "managed_response_invalid",
                "The managed endpoint enrollment did not activate the device.",
            ));
        }
        if response.device.endpoint_id != response.endpoint.endpoint_id
            || response.device.tenant_id != response.endpoint.tenant_id
            || response.device.organization_id != response.endpoint.organization_id
            || response.device.generation != response.endpoint.generation
        {
            return Err(entry_error(
                "managed_response_invalid",
                "The managed enrollment response identity does not match the endpoint.",
            ));
        }
        Ok(response)
    }

    pub async fn publish_catalog(
        &self,
        capabilities: &[super::wire::ManagedCapability],
        workspaces: &[super::wire::ManagedWorkspace],
    ) -> Result<serde_json::Value> {
        self.send(
            "/api/endpoints/worker/catalog",
            json!({ "capabilities": capabilities, "workspaces": workspaces }),
        )
        .await
    }

    pub async fn poll(&self, request: &ManagedPollRequest) -> Result<ManagedPollResponse> {
        self.send("/api/endpoints/worker/poll", request.clone())
            .await
    }

    pub async fn start(
        &self,
        assignment: &super::wire::ManagedTaskAssignment,
    ) -> Result<ManagedStartResponse> {
        self.send(
            "/api/endpoints/worker/start",
            json!({
                "taskId": assignment.task_id,
                "leaseId": assignment.lease_id,
                "leaseSeq": assignment.lease_seq,
            }),
        )
        .await
    }

    /// Append one batch of structured timeline events under the lease
    /// tuple. Every call renews the server-side lease; the timeline is the
    /// durable progress channel.
    pub async fn events(
        &self,
        assignment: &super::wire::ManagedTaskAssignment,
        events: &[super::wire::ManagedTaskEvent],
    ) -> Result<super::wire::ManagedEventResponse> {
        self.send(
            "/api/endpoints/worker/event",
            json!({
                "taskId": assignment.task_id,
                "leaseId": assignment.lease_id,
                "leaseSeq": assignment.lease_seq,
                "events": events,
            }),
        )
        .await
    }

    /// `permission_id` is the stable device-created prompt identity; the
    /// server repeats the resolution until it is acknowledged in a later
    /// poll.
    pub async fn request_permission(
        &self,
        assignment: &super::wire::ManagedTaskAssignment,
        permission_id: &str,
        prompt: &serde_json::Value,
    ) -> Result<ManagedPermissionCreated> {
        self.send(
            "/api/endpoints/worker/permission",
            json!({
                "taskId": assignment.task_id,
                "leaseId": assignment.lease_id,
                "leaseSeq": assignment.lease_seq,
                "permissionId": permission_id,
                "prompt": prompt,
            }),
        )
        .await
    }

    /// Fetch the organization's detached-signature policy sheet scoped to
    /// this device's authenticated credential.
    pub async fn signature_policy(&self) -> Result<ManagedSignaturePolicyResponse> {
        self.send("/api/endpoints/worker/signature-policy", json!({}))
            .await
    }

    /// Upload the durable outcome. Replay of an identical outcome is
    /// idempotent server-side, so a retry after a lost acknowledgement never
    /// duplicates effects. Only the typed canonical task view counts as an
    /// acknowledgement — a bare `{ok:true}` never does.
    pub async fn complete(
        &self,
        outcome: &ManagedTaskOutcome,
    ) -> Result<super::wire::ManagedCompletionResponse> {
        self.send("/api/endpoints/worker/complete", outcome.clone())
            .await
    }

    /// Parks on `/api/endpoints/worker/wake` (`Upgrade: websocket`) until a
    /// server wake frame arrives, `stop` is requested, or the connection drops.
    pub async fn wait_for_wake(
        &self,
        stop: &std::sync::Arc< std::sync::atomic::AtomicBool >,
    ) -> Result<super::wake::WakeWaitOutcome> {
        let cfg = self.wake_config.clone();
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || super::wake::wait_for_wake_blocking(&cfg, &stop))
            .await
            .map_err(|e| {
                entry_error(
                    "managed_transport_failed",
                    "The managed wake waiter failed.",
                )
                .caused_by(e)
            })?
    }
}
