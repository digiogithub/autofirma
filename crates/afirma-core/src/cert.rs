//! X.509 certificate wrapper keeping the original DER encoding.

use crate::algorithm::KeyAlgorithm;
use crate::error::{Error, Result};
use crate::oids;
use der::{Decode, Encode};
use std::time::SystemTime;
use x509_cert::Certificate as X509;

#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    parsed: X509,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}
impl Eq for Certificate {}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let parsed = X509::from_der(der).map_err(|e| Error::InvalidData(format!("X.509: {e}")))?;
        Ok(Self {
            der: der.to_vec(),
            parsed,
        })
    }

    /// Accepts DER, PEM or Base64 (either alphabet) of DER.
    pub fn from_any(data: &[u8]) -> Result<Self> {
        if data.first() == Some(&0x30) {
            return Self::from_der(data);
        }
        let text = String::from_utf8_lossy(data);
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let der = crate::b64::decode(&body)
            .map_err(|e| Error::InvalidData(format!("certificate Base64: {e}")))?;
        Self::from_der(&der)
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn x509(&self) -> &X509 {
        &self.parsed
    }

    pub fn subject(&self) -> &x509_cert::name::Name {
        self.parsed.tbs_certificate().subject()
    }

    pub fn issuer(&self) -> &x509_cert::name::Name {
        self.parsed.tbs_certificate().issuer()
    }

    /// RFC 4514 string of the subject.
    pub fn subject_dn(&self) -> String {
        self.subject().to_string()
    }

    pub fn issuer_dn(&self) -> String {
        self.issuer().to_string()
    }

    pub fn subject_cn(&self) -> Option<String> {
        name_attr(self.subject(), oids::AT_COMMON_NAME)
    }

    pub fn issuer_cn(&self) -> Option<String> {
        name_attr(self.issuer(), oids::AT_COMMON_NAME)
    }

    pub fn subject_attr(&self, oid: const_oid::ObjectIdentifier) -> Option<String> {
        name_attr(self.subject(), oid)
    }

    /// Serial number bytes (big-endian, as encoded).
    pub fn serial_bytes(&self) -> &[u8] {
        self.parsed.tbs_certificate().serial_number().as_bytes()
    }

    /// Serial number in lowercase hex without leading zero bytes.
    pub fn serial_hex(&self) -> String {
        let bytes = self.serial_bytes();
        let start = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len().saturating_sub(1));
        bytes[start..].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn not_before(&self) -> SystemTime {
        self.parsed
            .tbs_certificate()
            .validity()
            .not_before
            .to_system_time()
    }

    pub fn not_after(&self) -> SystemTime {
        self.parsed
            .tbs_certificate()
            .validity()
            .not_after
            .to_system_time()
    }

    pub fn is_expired_at(&self, t: SystemTime) -> bool {
        t > self.not_after() || t < self.not_before()
    }

    pub fn key_algorithm(&self) -> Result<KeyAlgorithm> {
        let oid = self
            .parsed
            .tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .oid;
        if oid == oids::RSA_ENCRYPTION {
            Ok(KeyAlgorithm::Rsa)
        } else if oid == oids::EC_PUBLIC_KEY {
            Ok(KeyAlgorithm::Ec)
        } else {
            Err(Error::UnsupportedAlgorithm(format!("public key {oid}")))
        }
    }

    /// DER of the SubjectPublicKeyInfo.
    pub fn spki_der(&self) -> Result<Vec<u8>> {
        Ok(self
            .parsed
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()?)
    }

    /// Raw extension value (the OCTET STRING contents) by OID.
    pub fn extension_value(&self, oid: const_oid::ObjectIdentifier) -> Option<&[u8]> {
        self.parsed
            .tbs_certificate()
            .extensions()?
            .iter()
            .find(|e| e.extn_id == oid)
            .map(|e| e.extn_value.as_bytes())
    }

    /// Key usage bits in Java `getKeyUsage()` order (digitalSignature, nonRepudiation,
    /// keyEncipherment, dataEncipherment, keyAgreement, keyCertSign, cRLSign, encipherOnly,
    /// decipherOnly). `None` when the extension is absent.
    pub fn key_usage(&self) -> Option<[bool; 9]> {
        let raw = self.extension_value(oids::KEY_USAGE)?;
        let bits = der::asn1::BitString::from_der(raw).ok()?;
        let bytes = bits.raw_bytes();
        let mut out = [false; 9];
        for (i, slot) in out.iter_mut().enumerate() {
            let byte = bytes.get(i / 8).copied().unwrap_or(0);
            *slot = byte & (0x80 >> (i % 8)) != 0;
        }
        Some(out)
    }

    /// SHA-1 thumbprint etc. of the DER.
    pub fn thumbprint(&self, digest: crate::DigestAlgorithm) -> Vec<u8> {
        digest.digest(&self.der)
    }
}

fn name_attr(name: &x509_cert::name::Name, oid: const_oid::ObjectIdentifier) -> Option<String> {
    for atv in name.iter() {
        if atv.oid == oid {
            return directory_string(&atv.value);
        }
    }
    None
}

/// Decodes a DirectoryString-like ASN.1 value (UTF8, Printable, IA5, BMP, Teletex) to text.
pub fn directory_string(value: &der::Any) -> Option<String> {
    use der::Tag;
    let bytes = value.value();
    match der::Tagged::tag(value) {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::TeletexString
        | Tag::VisibleString => Some(String::from_utf8_lossy(bytes).into_owned()),
        Tag::BmpString => {
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}
