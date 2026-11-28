//! Keystores: PKCS#12 files now; PKCS#11 and OS stores are added behind the same API.

pub mod pkcs11;
pub mod pkcs12;
pub mod software;
pub mod system;

use afirma_core::{Certificate, Result, SignerKey};
use std::sync::Arc;

/// An entry able to sign, as listed by a keystore.
#[derive(Clone)]
pub struct KeyEntry {
    pub alias: String,
    pub key: Arc<dyn SignerKey>,
}

impl KeyEntry {
    pub fn certificate(&self) -> &Certificate {
        self.key.certificate()
    }
}

impl std::fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("alias", &self.alias)
            .field("subject", &self.certificate().subject_dn())
            .finish()
    }
}

/// A loaded keystore.
pub trait KeyStore: Send + Sync {
    /// Entries with a private key, in store order.
    fn entries(&self) -> Result<Vec<KeyEntry>>;

    fn entry(&self, alias: &str) -> Result<Option<KeyEntry>> {
        Ok(self.entries()?.into_iter().find(|e| e.alias == alias))
    }
}
