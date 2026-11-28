//! Digest and signature algorithms with the names used by AutoFirma.

use crate::error::{Error, Result};
use crate::oids;
use const_oid::ObjectIdentifier;
use digest::Digest;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// Accepts `SHA1`, `SHA-1`, `SHA256`, `SHA-256`, ... (case-insensitive) and XML digest URIs.
    pub fn parse(name: &str) -> Result<Self> {
        let n = name.trim().to_ascii_uppercase().replace('-', "");
        match n.as_str() {
            "SHA1" | "SHA" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            _ => Self::from_xml_uri(name.trim())
                .ok_or_else(|| Error::UnsupportedAlgorithm(name.to_string())),
        }
    }

    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha1 => oids::SHA1,
            Self::Sha256 => oids::SHA256,
            Self::Sha384 => oids::SHA384,
            Self::Sha512 => oids::SHA512,
        }
    }

    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|d| d.oid() == *oid)
    }

    /// Name used by AutoFirma / Java (`SHA1`, `SHA256`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    /// JCA name (`SHA-1`, `SHA-256`, ...).
    pub fn jca_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }

    /// XMLDSig digest method URI, as in AutoFirma's `XMLConstants`.
    pub fn xml_uri(self) -> &'static str {
        match self {
            Self::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
            Self::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Self::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Self::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }

    pub fn from_xml_uri(uri: &str) -> Option<Self> {
        [Self::Sha1, Self::Sha256, Self::Sha384, Self::Sha512]
            .into_iter()
            .find(|d| d.xml_uri() == uri)
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1::Sha1::digest(data).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    Rsa,
    Ec,
}

impl KeyAlgorithm {
    pub fn jca_name(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Ec => "ECDSA",
        }
    }
}

/// Signature algorithm as named by AutoFirma (`SHA256withRSA`, `SHA512withECDSA`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SignatureAlgorithm {
    pub digest: DigestAlgorithm,
    pub key: KeyAlgorithm,
}

impl SignatureAlgorithm {
    pub const DEFAULT: SignatureAlgorithm = SignatureAlgorithm {
        digest: DigestAlgorithm::Sha512,
        key: KeyAlgorithm::Rsa,
    };

    /// Parses `SHAxwithRSA`, `SHAxwithECDSA` or a bare digest name (`SHA256`), the latter
    /// combined later with the key type (`composeSignatureAlgorithmName` in Java).
    /// `MD*` algorithms are rejected like in the original.
    pub fn parse(name: &str) -> Result<Self> {
        let n = name.trim();
        if n.to_ascii_uppercase().starts_with("MD") {
            return Err(Error::UnsupportedAlgorithm(n.to_string()));
        }
        let upper = n.to_ascii_uppercase();
        if let Some(idx) = upper.find("WITH") {
            let digest = DigestAlgorithm::parse(&upper[..idx])?;
            let key = match &upper[idx + 4..] {
                "RSA" => KeyAlgorithm::Rsa,
                "ECDSA" | "EC" => KeyAlgorithm::Ec,
                _ => return Err(Error::UnsupportedAlgorithm(n.to_string())),
            };
            Ok(Self { digest, key })
        } else {
            Ok(Self {
                digest: DigestAlgorithm::parse(n)?,
                key: KeyAlgorithm::Rsa,
            })
        }
    }

    /// Re-targets the algorithm to the actual key type.
    pub fn with_key(self, key: KeyAlgorithm) -> Self {
        Self {
            digest: self.digest,
            key,
        }
    }

    pub fn name(self) -> String {
        format!("{}with{}", self.digest.name(), self.key.jca_name())
    }

    /// Combined signature OID (`sha256WithRSAEncryption`, `ecdsa-with-SHA256`, ...).
    pub fn oid(self) -> ObjectIdentifier {
        match (self.key, self.digest) {
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha1) => oids::SHA1_WITH_RSA,
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha256) => oids::SHA256_WITH_RSA,
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha384) => oids::SHA384_WITH_RSA,
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha512) => oids::SHA512_WITH_RSA,
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha1) => oids::ECDSA_WITH_SHA1,
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha256) => oids::ECDSA_WITH_SHA256,
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha384) => oids::ECDSA_WITH_SHA384,
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha512) => oids::ECDSA_WITH_SHA512,
        }
    }

    /// XMLDSig signature method URI.
    pub fn xml_uri(self) -> &'static str {
        match (self.key, self.digest) {
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha1) => {
                "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
            }
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha256) => {
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
            }
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha384) => {
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
            }
            (KeyAlgorithm::Rsa, DigestAlgorithm::Sha512) => {
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
            }
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha1) => {
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
            }
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha256) => {
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
            }
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha384) => {
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
            }
            (KeyAlgorithm::Ec, DigestAlgorithm::Sha512) => {
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names() {
        let a = SignatureAlgorithm::parse("SHA256withRSA").unwrap();
        assert_eq!(a.digest, DigestAlgorithm::Sha256);
        assert_eq!(a.name(), "SHA256withRSA");
        assert_eq!(
            SignatureAlgorithm::parse("sha512").unwrap().digest,
            DigestAlgorithm::Sha512
        );
        assert_eq!(
            SignatureAlgorithm::parse("SHA384withECDSA").unwrap().key,
            KeyAlgorithm::Ec
        );
        assert!(SignatureAlgorithm::parse("MD5withRSA").is_err());
        assert_eq!(
            DigestAlgorithm::parse("SHA-256").unwrap(),
            DigestAlgorithm::Sha256
        );
    }
}
