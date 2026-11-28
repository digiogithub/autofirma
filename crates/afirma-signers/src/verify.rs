//! Cryptographic verification of signatures (integrity only: no trust or revocation checks).

use crate::xml::c14n::{self, Method, Options};
use crate::xml::Document;
use crate::{cades, pades, xades, SignFormat};
use afirma_core::{b64, oids, Certificate, DigestAlgorithm, Error, Result};
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::OctetString;
use der::Encode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validity {
    Valid,
    /// The signature does not match the signed data (text like the original).
    Invalid(String),
}

#[derive(Clone, Debug)]
pub struct SignerReport {
    pub subject: String,
    pub validity: Validity,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub format: SignFormat,
    pub signers: Vec<SignerReport>,
    /// The signed data was not available (explicit CAdES without data): only the signature
    /// over the signed attributes could be checked.
    pub incomplete: bool,
}

pub const MSG_INCOMPLETE: &str =
    "Validación incompleta: no se puede comprobar la validez por no tener los datos firmados";

impl Report {
    pub fn is_valid(&self) -> bool {
        !self.signers.is_empty() && self.signers.iter().all(|s| s.validity == Validity::Valid)
    }
}

pub const MSG_DATA_MISMATCH: &str = "la firma no se corresponde con los datos firmados";

/// Verifies a PKCS#1 v1.5 RSA signature with the certificate key.
pub fn verify_pkcs1(cert: &Certificate, digest: DigestAlgorithm, data: &[u8], sig: &[u8]) -> bool {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    let Ok(spki) = cert.spki_der() else {
        return false;
    };
    let Ok(pk) = rsa::PublicKey::from_public_key_der(&spki) else {
        return false;
    };
    let Ok(s) = Signature::try_from(sig) else {
        return false;
    };
    match digest {
        DigestAlgorithm::Sha1 => VerifyingKey::<sha1::Sha1>::new(pk).verify(data, &s).is_ok(),
        DigestAlgorithm::Sha256 => VerifyingKey::<sha2::Sha256>::new(pk)
            .verify(data, &s)
            .is_ok(),
        DigestAlgorithm::Sha384 => VerifyingKey::<sha2::Sha384>::new(pk)
            .verify(data, &s)
            .is_ok(),
        DigestAlgorithm::Sha512 => VerifyingKey::<sha2::Sha512>::new(pk)
            .verify(data, &s)
            .is_ok(),
    }
}

fn find_cert(sd: &SignedData, si: &SignerInfo) -> Option<Certificate> {
    let SignerIdentifier::IssuerAndSerialNumber(ias) = &si.sid else {
        return None;
    };
    sd.certificates.as_ref()?.0.iter().find_map(|c| match c {
        cms::cert::CertificateChoices::Certificate(x) => {
            let tbs = x.tbs_certificate();
            (tbs.issuer() == &ias.issuer && tbs.serial_number() == &ias.serial_number)
                .then(|| Certificate::from_der(&x.to_der().ok()?).ok())
                .flatten()
        }
        _ => None,
    })
}

fn signed_message_digest(si: &SignerInfo) -> Option<Vec<u8>> {
    si.signed_attrs
        .as_ref()?
        .iter()
        .find(|a| a.oid == oids::MESSAGE_DIGEST)
        .and_then(|a| {
            a.values
                .iter()
                .next()?
                .decode_as::<OctetString>()
                .ok()
                .map(|o| o.as_bytes().to_vec())
        })
}

fn verify_signer_info(
    sd: &SignedData,
    si: &SignerInfo,
    content_digest_input: Option<&[u8]>,
    out: &mut Vec<SignerReport>,
) {
    let cert = find_cert(sd, si);
    let subject = cert
        .as_ref()
        .and_then(Certificate::subject_cn)
        .unwrap_or_default();
    let validity = (|| {
        let cert = cert
            .as_ref()
            .ok_or("no se encuentra el certificado del firmante")?;
        let digest = DigestAlgorithm::from_oid(&si.digest_alg.oid)
            .ok_or("algoritmo de huella no soportado")?;
        let attrs = si
            .signed_attrs
            .as_ref()
            .ok_or("firma sin atributos firmados")?;
        let attrs_der = attrs.to_der().map_err(|_| "atributos no codificables")?;
        if !verify_pkcs1(cert, digest, &attrs_der, si.signature.as_bytes()) {
            return Err(MSG_DATA_MISMATCH);
        }
        if let Some(input) = content_digest_input {
            let md = signed_message_digest(si).ok_or("firma sin messageDigest")?;
            if md != digest.digest(input) {
                return Err(MSG_DATA_MISMATCH);
            }
        }
        Ok(())
    })();
    out.push(SignerReport {
        subject,
        validity: match validity {
            Ok(()) => Validity::Valid,
            Err(e) => Validity::Invalid(e.to_string()),
        },
    });
    // Countersignatures: their messageDigest covers this signature value.
    if let Some(un) = &si.unsigned_attrs {
        for a in un.iter().filter(|a| a.oid == oids::COUNTER_SIGNATURE) {
            for v in a.values.iter() {
                if let Ok(cs) = v.decode_as::<SignerInfo>() {
                    verify_signer_info(sd, &cs, Some(si.signature.as_bytes()), out);
                }
            }
        }
    }
}

/// Verifies a CMS/CAdES signature. `data` is required for explicit signatures.
pub fn verify_cades(signature: &[u8], data: Option<&[u8]>) -> Result<Vec<SignerReport>> {
    let sd = cades::parse_signed_data(signature)?;
    let content = data
        .map(<[u8]>::to_vec)
        .or_else(|| cades::embedded_content(&sd));
    let mut out = Vec::new();
    for si in sd.signer_infos.0.iter() {
        verify_signer_info(&sd, si, content.as_deref(), &mut out);
    }
    Ok(out)
}

pub fn verify_pades(pdf: &[u8]) -> Result<Vec<SignerReport>> {
    let mut out = Vec::new();
    for (cms, content) in pades::embedded_signatures(pdf)? {
        out.extend(verify_cades(&cms, Some(&content))?);
    }
    Ok(out)
}

pub fn verify_xades(xml: &[u8]) -> Result<Vec<SignerReport>> {
    let doc = Document::parse(xml)?;
    let mut out = Vec::new();
    for sig in xades::signatures(&doc) {
        let cert = doc
            .descendants(sig)
            .into_iter()
            .find(|&n| doc.is_element(n, xades::DS_NS, "X509Certificate"))
            .and_then(|n| b64::decode(&doc.text_content(n)).ok())
            .and_then(|d| Certificate::from_der(&d).ok());
        let subject = cert
            .as_ref()
            .and_then(Certificate::subject_cn)
            .unwrap_or_default();
        let validity = verify_one_xades(&doc, sig, cert.as_ref());
        out.push(SignerReport {
            subject,
            validity: match validity {
                Ok(()) => Validity::Valid,
                Err(e) => Validity::Invalid(e),
            },
        });
    }
    Ok(out)
}

fn verify_one_xades(
    doc: &Document,
    sig: usize,
    cert: Option<&Certificate>,
) -> std::result::Result<(), String> {
    let cert = cert.ok_or("no se encuentra el certificado del firmante")?;
    let child = |el: usize, local: &str| {
        doc.element_children(el)
            .find(|&c| doc.is_element(c, xades::DS_NS, local))
    };
    let si = child(sig, "SignedInfo").ok_or("firma sin SignedInfo")?;
    let sig_id = doc.attr(sig, "Id").unwrap_or("").to_string();
    for r in doc
        .element_children(si)
        .filter(|&r| doc.is_element(r, xades::DS_NS, "Reference"))
    {
        let uri = doc.attr(r, "URI").unwrap_or("");
        let dm = child(r, "DigestMethod")
            .and_then(|d| doc.attr(d, "Algorithm"))
            .ok_or("referencia sin DigestMethod")?;
        let digest = DigestAlgorithm::from_xml_uri(dm).ok_or("algoritmo de huella no soportado")?;
        let expected = child(r, "DigestValue")
            .map(|d| doc.text_content(d))
            .ok_or("referencia sin DigestValue")?;
        let transforms: Vec<xades::Transform> = child(r, "Transforms")
            .map(|ts| {
                doc.element_children(ts)
                    .filter_map(|t| match doc.attr(t, "Algorithm")? {
                        "http://www.w3.org/2000/09/xmldsig#base64" => {
                            Some(xades::Transform::Base64)
                        }
                        "http://www.w3.org/2000/09/xmldsig#enveloped-signature" => {
                            Some(xades::Transform::Enveloped)
                        }
                        "http://www.w3.org/TR/1999/REC-xpath-19991116" => {
                            Some(xades::Transform::XPathNotSignature)
                        }
                        u => Method::from_uri(u).map(|_| xades::Transform::C14n(u.to_string())),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let got = xades::reference_digest(doc, uri, &transforms, &sig_id, digest)
            .map_err(|e| e.to_string())?;
        if b64::decode(&expected).ok().as_deref() != Some(&got[..]) {
            return Err(MSG_DATA_MISMATCH.into());
        }
    }
    let cm = child(si, "CanonicalizationMethod")
        .and_then(|c| doc.attr(c, "Algorithm"))
        .unwrap_or(c14n::C14N);
    let (method, comments) = Method::from_uri(cm).ok_or("canonicalizacion no soportada")?;
    let canon = c14n::canonicalize_element(
        doc,
        si,
        Options {
            method,
            with_comments: comments,
            exclude: &c14n::no_exclusion,
        },
    );
    let sm = child(si, "SignatureMethod")
        .and_then(|c| doc.attr(c, "Algorithm"))
        .ok_or("firma sin SignatureMethod")?;
    let digest = ["sha1", "sha256", "sha384", "sha512"]
        .iter()
        .find(|d| sm.ends_with(*d))
        .and_then(|d| DigestAlgorithm::parse(d).ok())
        .ok_or("algoritmo de firma no soportado")?;
    let sv = child(sig, "SignatureValue")
        .map(|v| doc.text_content(v))
        .ok_or("firma sin SignatureValue")?;
    let sv = b64::decode(&sv).map_err(|_| "SignatureValue no es Base64")?;
    if !verify_pkcs1(cert, digest, canon.as_bytes(), &sv) {
        return Err(MSG_DATA_MISMATCH.into());
    }
    Ok(())
}

/// Detects the format and verifies every signer.
pub fn verify(signature: &[u8], data: Option<&[u8]>) -> Result<Report> {
    let format = SignFormat::detect_signature(signature).ok_or_else(|| {
        Error::InvalidSignature(
            "Los datos proporcionados no son una firma electrónica reconocida".into(),
        )
    })?;
    let incomplete = format == SignFormat::Cades
        && data.is_none()
        && cades::parse_signed_data(signature)
            .is_ok_and(|sd| cades::embedded_content(&sd).is_none());
    let signers = match format {
        SignFormat::Cades => verify_cades(signature, data)?,
        SignFormat::Pades => verify_pades(signature)?,
        SignFormat::Xades | SignFormat::FacturaE => verify_xades(signature)?,
        other => return Err(Error::UnsupportedFormat(other.name().into())),
    };
    Ok(Report {
        format,
        signers,
        incomplete,
    })
}
