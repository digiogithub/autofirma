//! Software keys (key material in memory), used by PKCS#12.

use afirma_core::{Certificate, DigestAlgorithm, Error, Result, SignerKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;

pub struct SoftwareRsaKey {
    key: RsaPrivateKey,
    chain: Vec<Certificate>,
}

impl SoftwareRsaKey {
    pub fn from_pkcs8_der(der: &[u8], chain: Vec<Certificate>) -> Result<Self> {
        if chain.is_empty() {
            return Err(Error::Keystore("private key without certificate".into()));
        }
        let key = RsaPrivateKey::from_pkcs8_der(der)
            .map_err(|e| Error::Keystore(format!("unsupported private key: {e}")))?;
        Ok(Self { key, chain })
    }
}

impl SignerKey for SoftwareRsaKey {
    fn certificate_chain(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, digest: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
        use rsa::pkcs1v15::SigningKey;
        let k = self.key.clone();
        let sig = match digest {
            DigestAlgorithm::Sha1 => SigningKey::<sha1::Sha1>::new(k).try_sign(data),
            DigestAlgorithm::Sha256 => SigningKey::<sha2::Sha256>::new(k).try_sign(data),
            DigestAlgorithm::Sha384 => SigningKey::<sha2::Sha384>::new(k).try_sign(data),
            DigestAlgorithm::Sha512 => SigningKey::<sha2::Sha512>::new(k).try_sign(data),
        }
        .map_err(|e| Error::Signing(e.to_string()))?;
        Ok(sig.to_vec())
    }
}
