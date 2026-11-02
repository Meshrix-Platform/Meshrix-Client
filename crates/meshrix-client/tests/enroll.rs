//! Headless enrollment against sealed-file custody — the worker path the
//! SDK exists for. No OS keychain, no endpoint contact.

use meshrix_client::{enroll_device, CustodyChoice, FileCustody};
use meshrix_entry_core::custody::{
    select_custody_adapter, CustodyOptions, CustodyPreference, FileCustodyConfig,
};
use meshrix_entry_core::identity::load_device_keypair;

fn file_custody(dir: &tempfile::TempDir) -> CustodyChoice {
    CustodyChoice::File(FileCustody {
        data_dir: dir.path().to_path_buf(),
        wrap_secret: std::array::from_fn(|i| i as u8 ^ (std::process::id() as u8)),
    })
}

#[test]
fn enroll_mints_identity_and_returns_only_public_material() {
    let dir = tempfile::tempdir().unwrap();
    let enrolled = enroll_device(&file_custody(&dir), None).unwrap();

    assert!(enrolled.device_id.starts_with("dev.entry."));
    assert!(enrolled.fingerprint.starts_with("fp."));
    assert!(!enrolled.spki_pin.is_empty() && !enrolled.spki_pin.contains('='));
    let record = enrolled.registration_record();
    for key in ["deviceId", "publicKey", "fingerprint", "spkiPin"] {
        assert!(record.get(key).is_some(), "registration record lacks {key}");
    }
    assert!(record.get("privateKey").is_none());
    assert!(record.get("secret").is_none());
}

#[test]
fn enrolled_key_round_trips_through_custody() {
    let dir = tempfile::tempdir().unwrap();
    let custody = file_custody(&dir);
    let enrolled = enroll_device(&custody, Some("dev.entry.testdev".into())).unwrap();
    assert_eq!(enrolled.device_id, "dev.entry.testdev");

    let adapter = select_custody_adapter(CustodyOptions {
        preference: CustodyPreference::File,
        file: Some(FileCustodyConfig {
            data_dir: dir.path().to_path_buf(),
            wrap_secret: std::array::from_fn(|i| i as u8 ^ (std::process::id() as u8)),
        }),
    })
    .unwrap();
    let keypair = load_device_keypair(&*adapter, None, "dev.entry.testdev")
        .unwrap()
        .expect("enrolled key must be loadable from custody");
    let _ = keypair;
}

#[test]
fn reenroll_is_idempotent_for_same_device_id() {
    let dir = tempfile::tempdir().unwrap();
    let custody = file_custody(&dir);
    let first = enroll_device(&custody, Some("dev.entry.dup".into())).unwrap();
    let again = enroll_device(&custody, Some("dev.entry.dup".into())).unwrap();
    // Re-enrolling must return the SAME identity — silently rotating a key
    // the registration ceremony already bound would strand authorization.
    assert_eq!(first.public_key, again.public_key);
    assert_eq!(first.spki_pin, again.spki_pin);
}
