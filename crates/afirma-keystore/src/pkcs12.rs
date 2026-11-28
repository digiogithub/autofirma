//! PKCS#12 / PFX keystore.

use crate::software::SoftwareRsaKey;
use crate::{KeyEntry, KeyStore};
use afirma_core::{Certificate, Error, Result};
use p12_keystore::{KeyStoreEntry, Pkcs12ImportPolicy};
use std::path::Path;
use std::sync::Arc;

pub struct Pkcs12Store {
    entries: Vec<KeyEntry>,
}

impl Pkcs12Store {
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        let data = std::fs::read(path.as_ref())?;
        Self::from_bytes(&data, password)
    }

    pub fn from_bytes(data: &[u8], password: &str) -> Result<Self> {
        let ks = p12_keystore::KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed)
            .map_err(|e| {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("mac") || msg.contains("password") {
                Error::KeystoreLocked
            } else {
                Error::Keystore(msg)
            }
        })?;
        let mut entries = Vec::new();
        for (alias, entry) in ks.entries() {
            let KeyStoreEntry::PrivateKeyChain(chain) = entry else {
                continue;
            };
            let certs: Vec<Certificate> = chain
                .certs()
                .iter()
                .map(|c| Certificate::from_der(c.as_der()))
                .collect::<Result<_>>()?;
            if certs.is_empty() {
                continue;
            }
            let certs = order_chain(certs);
            let key = SoftwareRsaKey::from_pkcs8_der(chain.key().as_der(), certs)?;
            entries.push(KeyEntry {
                alias: alias.clone(),
                key: Arc::new(key),
            });
        }
        Ok(Self { entries })
    }
}

impl KeyStore for Pkcs12Store {
    fn entries(&self) -> Result<Vec<KeyEntry>> {
        Ok(self.entries.clone())
    }
}

/// Puts the end-entity certificate first and follows issuer links (leaf -> root).
fn order_chain(mut certs: Vec<Certificate>) -> Vec<Certificate> {
    if certs.len() < 2 {
        return certs;
    }
    // The leaf is the certificate that issues no other certificate in the set.
    let leaf_idx = (0..certs.len())
        .find(|&i| {
            !certs.iter().enumerate().any(|(j, c)| {
                j != i && c.issuer() == certs[i].subject() && c.subject() != c.issuer()
            })
        })
        .unwrap_or(0);
    let mut ordered = vec![certs.remove(leaf_idx)];
    while let Some(pos) = certs.iter().position(|c| {
        let last = ordered.last().unwrap();
        last.issuer() == c.subject() && last.subject() != last.issuer()
    }) {
        ordered.push(certs.remove(pos));
    }
    ordered.extend(certs);
    ordered
}
