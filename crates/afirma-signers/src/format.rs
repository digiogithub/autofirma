//! Format names and dispatch, like `AOSignerFactory`.

use crate::{cades, facturae, pades, xades, CounterSignTarget};
use afirma_core::{mime, Error, ExtraParams, Result, SignatureAlgorithm, SignerKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignFormat {
    Cades,
    CadesAsicS,
    Cms,
    Pades,
    Xades,
    XadesAsicS,
    FacturaE,
    XmlDSig,
    Odf,
    Ooxml,
    Pkcs1,
}

impl SignFormat {
    /// Parses a format name as accepted by the original (case-insensitive). Triphase
    /// variants (`CAdEStri`, ...) map to the same format; the caller decides the transport.
    /// `auto` is resolved with [`SignFormat::auto_for_data`].
    pub fn parse(name: &str) -> Result<Self> {
        let n = name.trim().to_ascii_lowercase();
        let n = n
            .strip_suffix("tri")
            .map(|s| s.trim_end_matches('-').to_string())
            .unwrap_or(n);
        Ok(match n.as_str() {
            "cades" => Self::Cades,
            "cades-asic-s" => Self::CadesAsicS,
            "cms/pkcs#7" | "cms" => Self::Cms,
            "pades" | "adobe pdf" | "adobe pdf triphase" => Self::Pades,
            "xades" | "xades detached" | "xades enveloped" | "xades enveloping" => Self::Xades,
            "xades-asic-s" => Self::XadesAsicS,
            "facturae" | "factura-e" => Self::FacturaE,
            "xmldsig" | "xmldsig detached" | "xmldsig enveloped" | "xmldsig enveloping" => {
                Self::XmlDSig
            }
            "odf" | "odf (open document format)" => Self::Odf,
            "ooxml" | "ooxml (office open xml)" => Self::Ooxml,
            "none" | "pkcs1" | "pkcs#1" => Self::Pkcs1,
            _ => return Err(Error::UnsupportedFormat(name.to_string())),
        })
    }

    /// Canonical name used on the wire (`AOSignConstants`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Cades => "CAdES",
            Self::CadesAsicS => "CAdES-ASiC-S",
            Self::Cms => "CMS/PKCS#7",
            Self::Pades => "PAdES",
            Self::Xades => "XAdES",
            Self::XadesAsicS => "XAdES-ASiC-S",
            Self::FacturaE => "FacturaE",
            Self::XmlDSig => "XMLDSig",
            Self::Odf => "ODF",
            Self::Ooxml => "OOXML",
            Self::Pkcs1 => "NONE",
        }
    }

    /// Output file extension (`getSignedName`).
    pub fn signed_extension(self) -> &'static str {
        match self {
            Self::Cades | Self::Cms => "csig",
            Self::CadesAsicS | Self::XadesAsicS => "asics",
            Self::Pades => "pdf",
            Self::Xades | Self::FacturaE | Self::XmlDSig => "xsig",
            Self::Odf => "odt",
            Self::Ooxml => "docx",
            Self::Pkcs1 => "sig",
        }
    }

    /// `auto` resolution for a sign operation: PDF -> PAdES, FacturaE -> FacturaE,
    /// XML -> XAdES, anything else -> CAdES.
    pub fn auto_for_data(data: &[u8]) -> Self {
        if data.starts_with(b"%PDF-") {
            Self::Pades
        } else if mime::is_xml(data) {
            if facturae::is_invoice(data) {
                Self::FacturaE
            } else {
                Self::Xades
            }
        } else {
            Self::Cades
        }
    }

    /// Format of an existing signature, in the detection order of `AOSignerFactory`.
    pub fn detect_signature(data: &[u8]) -> Option<Self> {
        if cades::is_cades(data) {
            return Some(Self::Cades);
        }
        if facturae::is_signed_invoice(data) {
            return Some(Self::FacturaE);
        }
        if xades::is_xades(data) {
            return Some(Self::Xades);
        }
        if pades::is_signed_pdf(data) {
            return Some(Self::Pades);
        }
        None
    }
}

fn unsupported(f: SignFormat) -> Error {
    Error::UnsupportedFormat(f.name().to_string())
}

pub fn sign(
    format: SignFormat,
    data: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    match format {
        SignFormat::Cades => cades::sign(data, key, algo, params),
        SignFormat::Pades => pades::sign(data, key, algo, params),
        SignFormat::Xades => xades::sign(data, key, algo, params),
        SignFormat::FacturaE => facturae::sign(data, key, algo, params),
        SignFormat::Pkcs1 => key.sign(algo.digest, data),
        other => Err(unsupported(other)),
    }
}

pub fn cosign(
    format: SignFormat,
    signature: &[u8],
    data: Option<&[u8]>,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    match format {
        SignFormat::Cades => cades::cosign(signature, data, key, algo, params),
        SignFormat::Pades => pades::cosign(signature, key, algo, params),
        SignFormat::Xades => xades::cosign(signature, key, algo, params),
        other => Err(unsupported(other)),
    }
}

pub fn countersign(
    format: SignFormat,
    signature: &[u8],
    target: CounterSignTarget,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    match format {
        SignFormat::Cades => cades::countersign(signature, target, key, algo, params),
        SignFormat::Xades => xades::countersign(signature, target, key, algo, params),
        other => Err(unsupported(other)),
    }
}
