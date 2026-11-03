//! Pairing wire vocabulary — port of `pairing-session.ts` contract types.
//!
//! The live pairing flow lives in `EntryService` over a narrow
//! `PairingEndpointPort`: invite validated → fresh device key into custody →
//! endpoint challenge → device-signed proof → enrolled device record. Honest
//! states: `offline`/`retry_required` are first-class outcomes.

use serde_json::Value;

use crate::error::Result;
use crate::wire::account::{AccountActionTarget, AccountAuthorityBinding};

use super::invite::PairingInvite;

#[derive(Debug, Clone)]
pub struct PairingChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at: String,
    pub account: AccountAuthorityBinding,
    pub target: AccountActionTarget,
}

#[derive(Debug, Clone)]
pub enum BeginOutcome {
    Challenge(Box<PairingChallenge>),
    Refused(String),
    Offline,
    Expired,
}

/// Narrow endpoint port the relay channel implements (`PairingEndpointPort`).
/// Native `async_trait` replacement via boxed futures keeps the trait
/// object-safe without another dependency.
pub trait PairingEndpointPort: Send + Sync {
    fn begin_pairing(
        &self,
        invite: &PairingInvite,
        device_id: &str,
        device_public_key: &str,
    ) -> impl std::future::Future<Output = Result<BeginOutcome>> + Send;

    fn complete_pairing(
        &self,
        completion: &PairingCompletionRequest,
    ) -> impl std::future::Future<Output = Result<CompleteOutcomeRaw>> + Send;
}

/// The endpoint-returned receipt, pre-validation.
#[derive(Debug, Clone)]
pub enum CompleteOutcomeRaw {
    Enrolled {
        capability_grant_ref: String,
        admission_generation: u64,
        revocation_revision: u64,
        endpoint_peer_identity: Option<Value>,
    },
    Refused(String),
}

/// The exact signed operation checkpointed in custody before dispatch —
/// replayed verbatim after an ambiguous outcome or a restart so the
/// endpoint's operationId dedup returns the original enrollment.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingCompletionRequest {
    pub invite: Value,
    pub challenge_id: String,
    pub device_id: String,
    pub device_public_key: String,
    pub entry_peer_identity: Value,
    pub signature: String,
    pub account: AccountAuthorityBinding,
    pub permit_id: String,
    pub purpose: String,
    pub target: AccountActionTarget,
    pub operation_id: String,
}
