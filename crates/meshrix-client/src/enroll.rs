//! Headless device enrollment: mint the identity key into custody and hand
//! the public material to whatever registration ceremony the deployment
//! uses. Interactive pairing stays with the Entry product — this is the
//! worker/automation path.

use meshrix_entry_core::cert::ed25519_spki_pin_from_raw;
use meshrix_entry_core::error::{entry_error, Result};
use meshrix_entry_core::identity::{enroll_device_identity, load_device_keypair};
use meshrix_entry_core::keys::spki_sha256_fingerprint_raw;
use serde_json::{json, Value};

use crate::config::CustodyChoice;

/// Public enrollment facts — the only material that may cross a boundary.
/// Private key material never leaves custody.
#[derive(Debug, Clone)]
pub struct EnrolledDevice {
    /// `dev.entry.<opaque>` under the default custody ref prefix.
    pub device_id: String,
    /// Raw Ed25519 public key, base64url — the registered identity key.
    pub public_key: String,
    /// `fp.<sha256(spki)>` display fingerprint.
    pub fingerprint: String,
    /// base64url SHA-256 SPKI pin the registration ceremony binds to the
    /// device's scope.
    pub spki_pin: String,
}

impl EnrolledDevice {
    /// Facts a ceremony needs, as JSON — safe to hand to a registrar.
    pub fn registration_record(&self) -> Value {
        json!({
            "deviceId": self.device_id,
            "publicKey": self.public_key,
            "fingerprint": self.fingerprint,
            "spkiPin": self.spki_pin,
        })
    }
}

/// Return the device identity held in `custody`, minting one when absent
/// (`device_id = None` generates `dev.entry.<opaque>`). Idempotent by
/// contract: a re-run over existing custody returns the SAME identity —
/// silently rotating a key a registration ceremony already bound would
/// strand the device's authorization, so existing material always wins.
/// Private key material never leaves custody.
pub fn enroll_device(custody: &CustodyChoice, device_id: Option<String>) -> Result<EnrolledDevice> {
    let adapter = custody.select()?;
    let (device_id, public_key, fingerprint) = match device_id {
        Some(id) => match load_device_keypair(&*adapter, None, &id)? {
            Some(existing) => (
                id,
                existing.public_key_b64u(),
                spki_sha256_fingerprint_raw(&existing.public_key_raw()),
            ),
            None => {
                let minted = enroll_device_identity(&*adapter, None, Some(id))?;
                (minted.device_id, minted.public_key, minted.fingerprint)
            }
        },
        None => {
            let minted = enroll_device_identity(&*adapter, None, None)?;
            (minted.device_id, minted.public_key, minted.fingerprint)
        }
    };
    let spki_pin = ed25519_spki_pin_from_raw(&public_key).ok_or_else(|| {
        entry_error(
            "enroll_key_malformed",
            "The enrolled device key did not decode as Ed25519 SPKI.",
        )
    })?;
    Ok(EnrolledDevice {
        device_id,
        public_key,
        fingerprint,
        spki_pin,
    })
}
