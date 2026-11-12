//! Neutral Agent-side custody secret resolution, shared by the service,
//! managed CLI and future managed GUI/service composition.

use std::sync::Arc;

use crate::custody::CustodyAdapter;
use crate::managed::config::MANAGED_CREDENTIAL_REF_PREFIX;

/// A4AA secret references resolve through custody only at launch time; values
/// are never persisted in the AwP registry document.
pub struct CustodySecretResolver {
    pub custody: Arc<dyn CustodyAdapter>,
}

#[async_trait::async_trait]
impl a4aa::SecretResolver for CustodySecretResolver {
    async fn resolve(&self, reference: &str) -> Option<String> {
        // The managed device credential is runtime state, never an
        // Agent-visible secret.
        if reference.starts_with(MANAGED_CREDENTIAL_REF_PREFIX) {
            return None;
        }
        self.custody
            .load_secret(reference)
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    }
}
