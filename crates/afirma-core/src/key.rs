//! Signing key abstraction.

use crate::algorithm::{DigestAlgorithm, KeyAlgorithm};
use crate::cert::Certificate;
use crate::error::Result;

/// A private key able to sign. Implementations never need to expose key material:
/// PKCS#11 tokens and OS keystores sign internally.
pub trait SignerKey: Send + Sync {
    /// Certificate chain, signing certificate first.
    fn certificate_chain(&self) -> &[Certificate];

    /// Signs `data` with `digest` (the implementation hashes the data).
    /// RSA keys produce PKCS#1 v1.5 signatures; EC keys produce DER-encoded ECDSA signatures.
    fn sign(&self, digest: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>>;

    fn certificate(&self) -> &Certificate {
        &self.certificate_chain()[0]
    }

    fn key_algorithm(&self) -> Result<KeyAlgorithm> {
        self.certificate().key_algorithm()
    }
}
