//! Detached Ed25519 task signature verification and organization policy
//! evaluation (`meshrix.managed-endpoint/1`).
//!
//! The Meshrix server relays `ManagedSignature` byte-for-byte without holding
//! signing keys. This module evaluates signatures on the device against:
//! 1. The organization's `signaturePolicy` sheet (synced via
//!    `POST /api/endpoints/worker/signature-policy` into `managed/signature-policy.json`).
//! 2. Device-local trusted Ed25519 keys and strict-requirement flags in
//!    `ManagedConfig.security`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::b64::{b64u_decode, b64u_encode};
use crate::error::{entry_error, Result};

use super::config::{managed_dir, ManagedSecuritySettings};
use super::wire::{ManagedSignature, ManagedTaskAssignment};

const MAX_SIGNATURE_PAYLOAD_BYTES: usize = 8 * 1024;
const MAX_SIGNATURE_POLICY_BYTES: usize = 32 * 1024;
const SIGNATURE_POLICY_FILE: &str = "signature-policy.json";

/// Device-pinned or organization-published Ed25519 verifying key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedSigningKey {
    pub key_id: String,
    /// 32-byte Ed25519 public key encoded as base64url (no padding) or 64-hex.
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureRequirement {
    Optional,
    MutatingOnly,
    Required,
}

/// State of the device's cached organization signature policy sheet.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyCacheState {
    /// No authenticated organization signature policy has been synced and
    /// persisted on this device yet (`managed/signature-policy.json` is absent).
    Missing,
    /// An authenticated organization policy response has been persisted on disk.
    /// `None` means the organization explicitly published no policy sheet
    /// (`{"policy": null}`); `Some(doc)` holds the published JSON object.
    Present(Option<Value>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "status",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SignatureVerificationStatus {
    Verified { key_id: String },
    UnsignedAllowed,
}

impl SignatureVerificationStatus {
    pub fn code_label(&self) -> String {
        match self {
            Self::Verified { key_id } => format!("verified:{key_id}"),
            Self::UnsignedAllowed => "unsigned".to_string(),
        }
    }
}

fn policy_path(data_dir: &Path) -> PathBuf {
    managed_dir(data_dir).join(SIGNATURE_POLICY_FILE)
}

/// Load the cached organization signature policy state, distinguishing an
/// unsynced/missing policy file from an authenticated persisted policy sheet.
pub fn load_signature_policy_state(data_dir: &Path) -> Result<PolicyCacheState> {
    let path = policy_path(data_dir);
    use std::io::Read;
    let raw = match crate::private_fs::open_owned_file(&path) {
        Ok(mut file) => {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).map_err(|e| {
                entry_error(
                    "managed_signature_policy_read_failed",
                    "The cached signature policy could not be read.",
                )
                .caused_by(e)
            })?;
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PolicyCacheState::Missing);
        }
        Err(e) => {
            return Err(entry_error(
                "managed_signature_policy_read_failed",
                "The cached signature policy could not be read.",
            )
            .caused_by(e));
        }
    };
    if raw.len() > MAX_SIGNATURE_POLICY_BYTES {
        return Err(entry_error(
            "managed_signature_policy_invalid",
            "The cached signature policy exceeds the 32 KiB protocol bound.",
        ));
    }
    let parsed: Option<Value> = serde_json::from_slice(&raw).map_err(|e| {
        entry_error(
            "managed_signature_policy_invalid",
            "The cached signature policy is malformed JSON.",
        )
        .caused_by(e)
    })?;
    if let Some(ref doc) = parsed {
        if !doc.is_object() {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The cached signature policy must be a JSON object or null.",
            ));
        }
    }
    Ok(PolicyCacheState::Present(parsed))
}

/// Load the cached organization signature policy sheet, if any.
pub fn load_signature_policy(data_dir: &Path) -> Result<Option<Value>> {
    match load_signature_policy_state(data_dir)? {
        PolicyCacheState::Missing => Ok(None),
        PolicyCacheState::Present(policy) => Ok(policy),
    }
}

/// Persist the organization's signature policy sheet atomically (`None` clears).
pub fn save_signature_policy(data_dir: &Path, policy: Option<&Value>) -> Result<()> {
    super::config::ensure_managed_root(data_dir)?;
    if let Some(doc) = policy {
        if !doc.is_object() {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The organization signature policy must be a JSON object.",
            ));
        }
        let encoded = serde_json::to_vec(doc)?;
        if encoded.len() > MAX_SIGNATURE_POLICY_BYTES {
            return Err(entry_error(
                "managed_signature_policy_invalid",
                "The organization signature policy exceeds the 32 KiB protocol bound.",
            ));
        }
    }
    let body = serde_json::to_vec_pretty(&policy)?;
    crate::private_fs::private_write_atomic(&policy_path(data_dir), &body).map_err(|e| {
        entry_error(
            "managed_signature_policy_write_failed",
            "The signature policy could not be persisted.",
        )
        .caused_by(e)
    })
}

/// Canonical deterministic JSON bytes (recursively sorted object keys, no
/// insignificant whitespace) used as the detached Ed25519 signing input.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out.into_bytes()
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_string(s) {
                out.push_str(&encoded);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Ok(encoded_key) = serde_json::to_string(key.as_str()) {
                    out.push_str(&encoded_key);
                }
                out.push(':');
                write_canonical_json(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Evaluate an incoming assignment's detached `ManagedSignature` against the
/// device security settings and capability posture before the task is
/// authorized to launch. Organization policy participates only when the local
/// operator explicitly accepts it as advisory input.
///
/// With advisory org policy enabled, fails closed when no authenticated
/// organization signature policy has been synced yet unless the device
/// explicitly opted into local unsigned-dev mode or the task carries a valid
/// signature verified by a locally pinned trusted key.
pub fn verify_assignment_signature(
    assignment: &ManagedTaskAssignment,
    policy_state: &PolicyCacheState,
    local_security: &ManagedSecuritySettings,
    capability_requires_signature: bool,
    capability_is_mutating: bool,
) -> Result<SignatureVerificationStatus> {
    // Cloud policy is advisory only after explicit local opt-in. In the
    // internet-safe default this device's policy is the sole authority: an
    // unsynced or weak cloud sheet can neither require nor relax verification.
    let use_org_policy = local_security.accept_advisory_org_policy;
    let (policy_missing, org_policy) = match (use_org_policy, policy_state) {
        (true, PolicyCacheState::Missing) => (true, None),
        (true, PolicyCacheState::Present(pol)) => (false, pol.as_ref()),
        (false, _) => (false, None),
    };

    let org_requires = if !use_org_policy {
        false
    } else {
        match policy_state {
            PolicyCacheState::Missing => false,
            PolicyCacheState::Present(pol) => match parse_policy_requirement(pol.as_ref()) {
                SignatureRequirement::Required => true,
                SignatureRequirement::MutatingOnly => capability_is_mutating,
                SignatureRequirement::Optional => false,
            },
        }
    };
    let must_verify =
        local_security.require_signature || capability_requires_signature || org_requires;
    let unsynced_blocks_unsigned = policy_missing && !local_security.allow_unsigned_without_policy;

    let trusted_keys = collect_trusted_keys(org_policy, local_security)?;

    let Some(sig) = &assignment.signature else {
        if must_verify {
            return Err(entry_error(
                "managed_signature_required",
                "A verified Ed25519 task signature is required by policy before execution.",
            ));
        }
        if unsynced_blocks_unsigned {
            return Err(entry_error(
                "managed_signature_policy_unsynced",
                "Organization signature policy has not been synced; unsigned tasks are refused until an authenticated policy is persisted.",
            ));
        }
        return Ok(SignatureVerificationStatus::UnsignedAllowed);
    };

    validate_signature_envelope(sig)?;

    if sig.algorithm != "ed25519" {
        return Err(entry_error(
            "managed_signature_invalid",
            format!(
                "Unsupported task signature algorithm '{}'; expected 'ed25519'.",
                sig.algorithm
            ),
        ));
    }

    // Whenever a signature is attached and either verification is required OR
    // the key table is non-empty, verify cryptographically and check claims.
    let Some(verifying_key) = trusted_keys.get(&sig.key_id) else {
        if must_verify || !trusted_keys.is_empty() {
            return Err(entry_error(
                "managed_signature_untrusted",
                format!(
                    "Task signature keyId '{}' is not in the trusted signing key set.",
                    sig.key_id
                ),
            ));
        }
        if unsynced_blocks_unsigned {
            return Err(entry_error(
                "managed_signature_policy_unsynced",
                "Organization signature policy has not been synced; unverified task signatures are refused until an authenticated policy is persisted.",
            ));
        }
        // Even with no configured key table yet, validate payload binding so a
        // mismatched envelope never passes structural inspection.
        validate_payload_claims(&sig.payload, assignment)?;
        return Ok(SignatureVerificationStatus::UnsignedAllowed);
    };

    let raw_sig = decode_signature_bytes(&sig.signature)?;
    let signature = Signature::from_slice(&raw_sig).map_err(|_| {
        entry_error(
            "managed_signature_invalid",
            "The Ed25519 signature bytes are malformed.",
        )
    })?;

    let canonical_bytes = canonical_json_bytes(&sig.payload);
    let exact_bytes = serde_json::to_vec(&sig.payload).unwrap_or_default();
    let verified = verifying_key.verify(&canonical_bytes, &signature).is_ok()
        || (exact_bytes != canonical_bytes
            && verifying_key.verify(&exact_bytes, &signature).is_ok());

    if !verified {
        return Err(entry_error(
            "managed_signature_invalid",
            "Ed25519 signature verification failed for the task payload.",
        ));
    }

    validate_payload_claims(&sig.payload, assignment)?;

    Ok(SignatureVerificationStatus::Verified {
        key_id: sig.key_id.clone(),
    })
}

pub fn parse_verifying_key(encoded: &str) -> Result<VerifyingKey> {
    let trimmed = encoded.trim();
    let raw = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16).ok())
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| {
                entry_error(
                    "managed_signature_key_invalid",
                    "Invalid hex Ed25519 public key.",
                )
            })?
    } else {
        b64u_decode(trimmed, 64).map_err(|_| {
            entry_error(
                "managed_signature_key_invalid",
                "Ed25519 public key must be 32-byte base64url or 64-char hex.",
            )
        })?
    };
    let bytes: [u8; 32] = raw.try_into().map_err(|_| {
        entry_error(
            "managed_signature_key_invalid",
            "Ed25519 public key must decode to exactly 32 bytes.",
        )
    })?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| {
        entry_error(
            "managed_signature_key_invalid",
            "Ed25519 public key point is invalid.",
        )
    })
}

fn decode_signature_bytes(encoded: &str) -> Result<Vec<u8>> {
    let bytes = b64u_decode(encoded, 128).map_err(|_| {
        entry_error(
            "managed_signature_invalid",
            "Managed signature value must be valid base64url.",
        )
    })?;
    if bytes.len() != 64 {
        return Err(entry_error(
            "managed_signature_invalid",
            "Ed25519 detached signature must be 64 bytes.",
        ));
    }
    Ok(bytes)
}

fn validate_signature_envelope(sig: &ManagedSignature) -> Result<()> {
    let alg_ok = !sig.algorithm.is_empty()
        && sig.algorithm.len() <= 64
        && sig
            .algorithm
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && sig.algorithm.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    let key_ok = (1..=160).contains(&sig.key_id.len())
        && sig
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    let val_ok = (1..=2048).contains(&sig.signature.len())
        && sig
            .signature
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    let payload_len = serde_json::to_vec(&sig.payload)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);

    if !alg_ok || !key_ok || !val_ok || payload_len > MAX_SIGNATURE_PAYLOAD_BYTES {
        return Err(entry_error(
            "managed_signature_invalid",
            "The detached task signature envelope violates protocol bounds.",
        ));
    }
    Ok(())
}

fn validate_payload_claims(payload: &Value, assignment: &ManagedTaskAssignment) -> Result<()> {
    let obj = payload.as_object().ok_or_else(|| {
        entry_error(
            "managed_signature_invalid",
            "Signed task payload must be a JSON object.",
        )
    })?;

    // Required dispatch commitments: the exact admitted task, capabilityId
    // and input must match. Task identity is determined server-side from the
    // scoped idempotent request, so the signing authority must commit to it
    // before submission rather than merely naming a capability.
    let signed_task = obj.get("taskId").and_then(Value::as_str).ok_or_else(|| {
        entry_error(
            "managed_signature_invalid",
            "Signed task payload must commit to 'taskId'.",
        )
    })?;
    if signed_task != assignment.task_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed taskId does not match the task assignment.",
        ));
    }

    let signed_cap = obj
        .get("capabilityId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            entry_error(
                "managed_signature_invalid",
                "Signed task payload must commit to 'capabilityId'.",
            )
        })?;
    if signed_cap != assignment.capability_id {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed capabilityId does not match the task assignment.",
        ));
    }

    let signed_input = obj.get("input");
    let signed_input_digest = obj.get("inputDigest").and_then(Value::as_str);
    if signed_input.is_some() == signed_input_digest.is_some() {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed task payload must commit to exactly one of 'input' or 'inputDigest'.",
        ));
    }
    if let Some(signed_input) = signed_input {
        if canonical_json_bytes(signed_input) != canonical_json_bytes(&assignment.input) {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed input does not match the task assignment input.",
            ));
        }
    }
    if let Some(digest) = signed_input_digest {
        let actual = b64u_encode(&Sha256::digest(canonical_json_bytes(&assignment.input)));
        if digest != actual {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed inputDigest does not match the task assignment input.",
            ));
        }
    }

    if let Some(rev) = obj.get("capabilityRevision").and_then(Value::as_u64) {
        if rev != assignment.capability_revision {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed capabilityRevision does not match the task assignment.",
            ));
        }
    }

    if let Some(org) = obj.get("organizationId").and_then(Value::as_str) {
        if org != assignment.organization_id {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed organizationId does not match this device's organization.",
            ));
        }
    }

    if let Some(ep) = obj.get("endpointId").and_then(Value::as_str) {
        if !ep.is_empty() && ep != assignment.endpoint_id {
            return Err(entry_error(
                "managed_signature_invalid",
                "Signed endpointId does not match this device.",
            ));
        }
    }

    // Workspace commitment: if the assignment binds a workspace, a signed
    // workspaceId (or absence) must match so a workspace-less signature cannot
    // be redirected onto a local repository checkout.
    let signed_ws = obj
        .get("workspaceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let assigned_ws = assignment.workspace_id.as_deref().filter(|s| !s.is_empty());
    if signed_ws != assigned_ws {
        return Err(entry_error(
            "managed_signature_invalid",
            "Signed workspaceId does not match the task assignment workspace.",
        ));
    }

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Some(not_before) = obj.get("notBeforeMs").and_then(Value::as_u64) {
        if now_ms + 30_000 < not_before {
            return Err(entry_error(
                "managed_signature_invalid",
                "Task signature is not yet valid (notBeforeMs).",
            ));
        }
    }
    if let Some(expires_at) = obj.get("expiresAtMs").and_then(Value::as_u64) {
        if now_ms > expires_at {
            return Err(entry_error(
                "managed_signature_invalid",
                "Task signature has expired (expiresAtMs).",
            ));
        }
    }

    Ok(())
}

fn parse_policy_requirement(org_policy: Option<&Value>) -> SignatureRequirement {
    let Some(obj) = org_policy.and_then(Value::as_object) else {
        return SignatureRequirement::Optional;
    };
    if obj.get("requireSignature").and_then(Value::as_bool) == Some(true)
        || obj.get("required").and_then(Value::as_bool) == Some(true)
    {
        return SignatureRequirement::Required;
    }
    match obj
        .get("mode")
        .or_else(|| obj.get("enforcement"))
        .and_then(Value::as_str)
    {
        Some("required" | "enforce" | "strict") => SignatureRequirement::Required,
        Some("mutating-only" | "mutating_only" | "writable") => SignatureRequirement::MutatingOnly,
        Some("optional" | "disabled" | "none" | "off") | None => SignatureRequirement::Optional,
        // Fail closed on unrecognized enforcement modes rather than downgrading
        // to optional unsigned execution.
        Some(_) => SignatureRequirement::Required,
    }
}

fn collect_trusted_keys(
    org_policy: Option<&Value>,
    local_security: &ManagedSecuritySettings,
) -> Result<BTreeMap<String, VerifyingKey>> {
    let mut out = BTreeMap::new();
    if let Some(obj) = org_policy.and_then(Value::as_object) {
        if let Some(keys_val) = obj.get("trustedKeys").or_else(|| obj.get("keys")) {
            match keys_val {
                Value::Array(items) => {
                    for item in items {
                        if let (Some(kid), Some(pk)) = (
                            item.get("keyId").and_then(Value::as_str),
                            item.get("publicKey").and_then(Value::as_str),
                        ) {
                            if let Ok(vk) = parse_verifying_key(pk) {
                                out.insert(kid.to_string(), vk);
                            }
                        }
                    }
                }
                Value::Object(map) => {
                    for (kid, val) in map {
                        let pk_opt = val
                            .as_str()
                            .or_else(|| val.get("publicKey").and_then(Value::as_str));
                        if let Some(pk) = pk_opt {
                            if let Ok(vk) = parse_verifying_key(pk) {
                                out.insert(kid.clone(), vk);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Local operator-pinned keys take precedence over organization keys on collision.
    for key in &local_security.trusted_keys {
        let vk = parse_verifying_key(&key.public_key)?;
        out.insert(key.key_id.clone(), vk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b64::b64u_encode;
    use crate::managed::wire::MANAGED_ENDPOINT_PROTOCOL;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::TryRngCore;
    use serde_json::json;

    fn sample_assignment(sig: Option<ManagedSignature>) -> ManagedTaskAssignment {
        ManagedTaskAssignment {
            protocol: MANAGED_ENDPOINT_PROTOCOL.to_string(),
            task_id: "task_sig_01".to_string(),
            endpoint_id: "end_01".to_string(),
            organization_id: "org_01".to_string(),
            capability_id: "agent.codex".to_string(),
            capability_revision: 2,
            workspace_id: Some("repo.main".to_string()),
            input: json!({ "prompt": "run cargo check" }),
            lease_id: "lease_00000001".to_string(),
            lease_seq: 1,
            signature: sig,
        }
    }

    #[test]
    fn ed25519_signature_verifies_and_rejects_input_or_workspace_tampering() {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.try_fill_bytes(&mut seed).unwrap();
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_b64 = b64u_encode(signing_key.verifying_key().as_bytes());

        let payload = json!({
            "taskId": "task_sig_01",
            "organizationId": "org_01",
            "endpointId": "end_01",
            "capabilityId": "agent.codex",
            "capabilityRevision": 2,
            "workspaceId": "repo.main",
            "inputDigest": b64u_encode(&Sha256::digest(canonical_json_bytes(&json!({ "prompt": "run cargo check" })))),
        });
        let sig_bytes = signing_key.sign(&canonical_json_bytes(&payload));
        let sig = ManagedSignature {
            algorithm: "ed25519".to_string(),
            key_id: "org.key.1".to_string(),
            payload,
            signature: b64u_encode(&sig_bytes.to_bytes()),
        };

        let policy = PolicyCacheState::Present(Some(json!({
            "mode": "required",
            "trustedKeys": [{ "keyId": "org.key.1", "publicKey": pub_b64 }]
        })));
        let advisory_security = ManagedSecuritySettings {
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let assignment = sample_assignment(Some(sig));
        let status = verify_assignment_signature(
            &assignment,
            &policy,
            &advisory_security,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            status,
            SignatureVerificationStatus::Verified {
                key_id: "org.key.1".to_string()
            }
        );

        // Tamper with input: must fail closed.
        let mut tampered = assignment.clone();
        tampered.input = json!({ "prompt": "rm -rf ." });
        let err = verify_assignment_signature(
            &tampered,
            &policy,
            &advisory_security,
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "managed_signature_invalid");

        // Tamper with the admitted task identity: must fail closed.
        let mut wrong_task = assignment.clone();
        wrong_task.task_id = "task_other".to_string();
        let err = verify_assignment_signature(
            &wrong_task,
            &policy,
            &advisory_security,
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "managed_signature_invalid");

        // Missing signature under required policy: must fail closed.
        let unsigned = sample_assignment(None);
        let err = verify_assignment_signature(
            &unsigned,
            &policy,
            &advisory_security,
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "managed_signature_required");
    }

    #[test]
    fn missing_policy_cache_fails_closed_while_persisted_optional_allows_unsigned() {
        let dir = tempfile::tempdir().unwrap();
        let unsigned = sample_assignment(None);

        // Fresh device with no persisted policy file reports Missing and
        // refuses unsigned work by default.
        let state = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(state, PolicyCacheState::Missing);
        let advisory_security = ManagedSecuritySettings {
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let err = verify_assignment_signature(
            &unsigned,
            &state,
            &advisory_security,
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "managed_signature_policy_unsynced");

        // Explicit local unsigned-dev opt-in permits unsigned work when unsynced,
        // unless local require_signature is set.
        let dev_sec = ManagedSecuritySettings {
            allow_unsigned_without_policy: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        assert_eq!(
            verify_assignment_signature(&unsigned, &state, &dev_sec, false, true).unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );
        let strict_dev_sec = ManagedSecuritySettings {
            require_signature: true,
            allow_unsigned_without_policy: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        assert_eq!(
            verify_assignment_signature(&unsigned, &state, &strict_dev_sec, false, true)
                .unwrap_err()
                .code,
            "managed_signature_required"
        );

        // Authenticated persisted policy explicitly setting optional mode works.
        let optional_doc = json!({ "mode": "optional" });
        save_signature_policy(dir.path(), Some(&optional_doc)).unwrap();
        let persisted = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(persisted, PolicyCacheState::Present(Some(optional_doc)));
        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &persisted,
                &advisory_security,
                false,
                true,
            )
            .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        // Authenticated persisted policy returning null (`{"policy": null}`)
        // is distinct from Missing and permits unsigned work.
        save_signature_policy(dir.path(), None).unwrap();
        let persisted_null = load_signature_policy_state(dir.path()).unwrap();
        assert_eq!(persisted_null, PolicyCacheState::Present(None));
        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &persisted_null,
                &advisory_security,
                false,
                true,
            )
            .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        // Unrecognized enforcement mode fails closed instead of falling back to optional.
        let unknown_mode = PolicyCacheState::Present(Some(json!({ "mode": "hardware-only" })));
        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &unknown_mode,
                &advisory_security,
                false,
                true,
            )
            .unwrap_err()
            .code,
            "managed_signature_required"
        );
    }

    #[test]
    fn local_sovereignty_ignores_cloud_policy_and_cloud_cannot_weaken_local_requirement() {
        let unsigned = sample_assignment(None);
        let cloud_required = PolicyCacheState::Present(Some(json!({
            "mode": "required",
            "trustedKeys": []
        })));

        // Default sovereignty: cloud-required policy has no authority here;
        // unsigned work is governed only by the local default.
        assert_eq!(
            verify_assignment_signature(
                &unsigned,
                &cloud_required,
                &ManagedSecuritySettings::default(),
                false,
                true,
            )
            .unwrap(),
            SignatureVerificationStatus::UnsignedAllowed
        );

        // Even when advisory org policy is explicitly accepted and cloud says
        // optional, a local strict requirement still fails closed.
        let local_strict = ManagedSecuritySettings {
            require_signature: true,
            accept_advisory_org_policy: true,
            ..Default::default()
        };
        let cloud_optional = PolicyCacheState::Present(Some(json!({ "mode": "optional" })));
        assert_eq!(
            verify_assignment_signature(&unsigned, &cloud_optional, &local_strict, false, true)
                .unwrap_err()
                .code,
            "managed_signature_required"
        );
    }

}
