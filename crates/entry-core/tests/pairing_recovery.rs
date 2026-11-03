//! Service-level pairing checkpoint lifecycle — the durable resume path is
//! exercised against the real `EntryService` with a controllable file
//! custody and no reachable relay.

use meshrix_entry_core::custody::CustodyPreference;
use meshrix_entry_core::identity::enroll_device_identity;
use meshrix_entry_core::service::{EntryService, FileCustodyOpts, ServiceConfig};

fn test_service(dir: &tempfile::TempDir) -> EntryService {
    let custody_dir = dir.path().join("custody");
    EntryService::open(
        dir.path().join("data"),
        ServiceConfig {
            account_origin: None,
            account_access: None,
            default_relay_service: None,
            allow_insecure_loopback: true,
            custody: CustodyPreference::File,
            file_custody: Some(FileCustodyOpts {
                data_dir: custody_dir.clone(),
                wrap_secret: rand::random::<[u8; 32]>(),
            }),
        },
    )
    .unwrap()
}

fn checkpoint_json(device_id: &str, public_key: &str) -> serde_json::Value {
    serde_json::json!({
        "bootstrap": {
            "bootstrap_id": "boot.test",
            "relay_admission": "a".repeat(40),
            "account": {"accountId": "acc.test", "authEpoch": 2},
            "tenant_id": "ten.test",
            "route_id": "route.test",
            "endpoint_device_id": "dev.endpoint",
            "endpoint_pin_ref": "pin.test",
            "entry_device_id": device_id,
            "mode": "personal",
            "admission_generation": 1,
            "revocation_revision": 1,
            "expires_at": "2999-01-01T00:00:00Z",
        },
        "completion": {
            "invite": {
                "schemaVersion": "v0.0.1:entry:pairing-invite-2",
                "kind": "entry-pairing-invite",
                "inviteId": "invite.test",
                "endpointRouteId": "route.test",
                "tenantId": "ten.test",
                "mode": "personal",
                "endpointDeviceId": "dev.endpoint",
                "endpointPrincipalRef": "principal.test",
                "endpointSpkiPin": "pin.test",
                "endpointPinRef": "pin.test",
                "relayService": "ws://127.0.0.1:1/relay",
                "vaultId": "vault.test",
                "recoveryAuthority": null,
                "issuedAt": "2024-01-01T00:00:00Z",
                "expiresAt": "2999-01-01T00:00:00Z",
                "pairingToken": "pairing.token",
            },
            "challengeId": "chal.test",
            "deviceId": device_id,
            "devicePublicKey": public_key,
            "entryPeerIdentity": null,
            "signature": "c2ln",
            "account": {"accountId": "acc.test", "authEpoch": 2},
            "permitId": format!("{}A", "a".repeat(42)),
            "purpose": "pair_device",
            "target": {
                "tenantId": "ten.test",
                "routeId": "route.test",
                "deviceId": device_id,
                "devicePublicKey": public_key,
                "grantRef": "grant.test",
                "scopes": ["vault.write"],
            },
            "operationId": "pair.operation.test",
        }
    })
}

#[test]
fn custody_conditional_ops_are_exclusive() {
    let dir = tempfile::tempdir().unwrap();
    let custody =
        meshrix_entry_core::custody::FileCustodyAdapter::new(dir.path().join("custody"), std::array::from_fn(|i| i as u8 ^ (std::process::id() as u8)))
            .unwrap();
    use meshrix_entry_core::custody::CustodyAdapter;
    // Create-only claim: the second writer loses the slot.
    assert!(custody
        .store_secret_if_absent("pairing.completion.pending", b"first")
        .unwrap());
    assert!(!custody
        .store_secret_if_absent("pairing.completion.pending", b"second")
        .unwrap());
    assert_eq!(
        custody
            .load_secret("pairing.completion.pending")
            .unwrap()
            .as_deref(),
        Some(b"first".as_slice())
    );
    // Conditional delete: mismatched content is preserved.
    assert!(!custody
        .delete_secret_if_matches("pairing.completion.pending", b"second")
        .unwrap());
    assert!(custody
        .delete_secret_if_matches("pairing.completion.pending", b"first")
        .unwrap());
    assert!(custody
        .load_secret("pairing.completion.pending")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn resume_without_checkpoint_is_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let service = test_service(&dir);
    assert!(service.resume_pairing_completion().await.unwrap().is_none());
}

#[tokio::test]
async fn malformed_checkpoint_is_reported_and_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let service = test_service(&dir);
    service
        .custody()
        .store_secret("pairing.completion.pending", b"not-json")
        .unwrap();
    let err = service.resume_pairing_completion().await.unwrap_err();
    assert_eq!(err.code, "pairing_checkpoint_invalid");
    assert_eq!(
        service
            .custody()
            .load_secret("pairing.completion.pending")
            .unwrap()
            .as_deref(),
        Some(b"not-json".as_slice())
    );
}

#[tokio::test]
async fn unreachable_replay_retains_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let service = test_service(&dir);
    let device = enroll_device_identity(service.custody(), None, None).unwrap();
    let checkpoint =
        serde_json::to_vec(&checkpoint_json(&device.device_id, &device.public_key)).unwrap();
    service
        .custody()
        .store_secret("pairing.completion.pending", &checkpoint)
        .unwrap();
    // The checkpoint is well-formed and the device key exists — the only
    // failure left is the unreachable relay, which must not retire it.
    // Asserted stage: the checkpoint parsed, the enrolled device identity
    // and certificate came out of custody, and replay reached the transport
    // — the forward-session connect is what actually fails here.
    let err = service.resume_pairing_completion().await.unwrap_err();
    assert_eq!(err.code, "entry_transport_open_failed");
    assert_eq!(
        service
            .custody()
            .load_secret("pairing.completion.pending")
            .unwrap()
            .as_deref(),
        Some(checkpoint.as_slice())
    );
}
