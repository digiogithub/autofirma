//! XAdES options from extraParams (`XAdESExtraParams`).

use crate::policy::{expand_policy, AdesPolicy, PolicyFormat};
use afirma_core::{DigestAlgorithm, Error, ExtraParams, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packaging {
    Enveloping,
    Detached,
    Enveloped,
}

#[derive(Clone, Debug)]
pub struct XadesConfig {
    pub packaging: Packaging,
    pub references_digest: DigestAlgorithm,
    /// Canonicalization transform for XML data (`None` when `canonicalizationAlgorithm=none`).
    pub c14n_transform: Option<String>,
    pub signed_info_c14n: String,
    pub xades_ns: String,
    pub signed_properties_type: String,
    pub keep_key_info_unsigned: bool,
    pub add_key_value: bool,
    pub add_key_name: bool,
    pub add_issuer_serial: bool,
    pub only_signing_certificate: bool,
    pub mime_type: Option<String>,
    pub content_type_oid: Option<String>,
    pub encoding: Option<String>,
    pub policy: Option<AdesPolicy>,
    pub claimed_roles: Vec<String>,
    pub city: Option<String>,
    pub province: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    /// FacturaE: enveloped without c14n/XPath transforms.
    pub facturae: bool,
    pub avoid_xpath_on_enveloped: bool,
    pub root_name: String,
}

pub const NS_1_3_2: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub const SIGNED_PROPERTIES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";

impl XadesConfig {
    pub fn from_params(params: &ExtraParams) -> Result<Self> {
        let mut p = params.clone();
        expand_policy(&mut p, PolicyFormat::Xades);
        let facturae = p.get_bool_or("facturaeSign", false);
        let packaging = match p.get_trimmed("format").unwrap_or("XAdES Enveloping") {
            f if f.eq_ignore_ascii_case("XAdES Enveloping") => Packaging::Enveloping,
            f if f.eq_ignore_ascii_case("XAdES Detached") => Packaging::Detached,
            f if f.eq_ignore_ascii_case("XAdES Enveloped") => Packaging::Enveloped,
            other => return Err(Error::UnsupportedFormat(format!("format={other}"))),
        };
        let references_digest = match p.get_trimmed("referencesDigestMethod") {
            Some(uri) => DigestAlgorithm::from_xml_uri(uri).ok_or_else(|| {
                Error::UnsupportedAlgorithm(format!("referencesDigestMethod={uri}"))
            })?,
            None => DigestAlgorithm::Sha512,
        };
        let c14n = p
            .get_trimmed("canonicalizationAlgorithm")
            .unwrap_or(crate::xml::c14n::C14N)
            .to_string();
        let (c14n_transform, signed_info_c14n) = if c14n.eq_ignore_ascii_case("none") {
            (None, crate::xml::c14n::C14N.to_string())
        } else {
            if crate::xml::c14n::Method::from_uri(&c14n).is_none() {
                return Err(Error::UnsupportedAlgorithm(format!(
                    "canonicalizationAlgorithm={c14n}"
                )));
            }
            (Some(c14n.clone()), c14n)
        };
        let baseline = p
            .get_trimmed("profile")
            .is_some_and(|v| v.eq_ignore_ascii_case("baseline"));
        let roles = p
            .get_trimmed("signerClaimedRoles")
            .map(|r| {
                r.split('|')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            packaging,
            references_digest,
            c14n_transform,
            signed_info_c14n,
            xades_ns: p
                .get_trimmed("xadesNamespace")
                .unwrap_or(NS_1_3_2)
                .to_string(),
            signed_properties_type: p
                .get_trimmed("signedPropertiesTypeUrl")
                .unwrap_or(SIGNED_PROPERTIES_TYPE)
                .to_string(),
            keep_key_info_unsigned: baseline || p.get_bool_or("keepKeyInfoUnsigned", false),
            add_key_value: p.get_bool_or("addKeyInfoKeyValue", true),
            add_key_name: p.get_bool_or("addKeyInfoKeyName", false),
            add_issuer_serial: p.get_bool_or("addKeyInfoX509IssuerSerial", false),
            only_signing_certificate: p.get_bool_or("includeOnlySignningCertificate", false),
            mime_type: p.get_trimmed("mimeType").map(str::to_string),
            content_type_oid: p.get_trimmed("contentTypeOid").map(str::to_string),
            encoding: p.get_trimmed("encoding").map(|e| {
                if e.eq_ignore_ascii_case("base64") {
                    "http://www.w3.org/2000/09/xmldsig#base64".to_string()
                } else {
                    e.to_string()
                }
            }),
            policy: AdesPolicy::from_params(&p)?,
            claimed_roles: roles,
            city: p.get_trimmed("signatureProductionCity").map(str::to_string),
            province: p
                .get_trimmed("signatureProductionProvince")
                .map(str::to_string),
            postal_code: p
                .get_trimmed("signatureProductionPostalCode")
                .map(str::to_string),
            country: p
                .get_trimmed("signatureProductionCountry")
                .map(str::to_string),
            facturae,
            avoid_xpath_on_enveloped: p.get_bool_or("avoidXpathExtraTransformsOnEnveloped", false),
            root_name: p
                .get_trimmed("RootXmlNodeName")
                .unwrap_or("AFIRMA")
                .to_string(),
        })
    }
}
