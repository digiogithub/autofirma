//! CAdES configuration read from extraParams (`CAdESParameters.load`).

use crate::policy::{expand_policy, AdesPolicy, PolicyFormat};
use afirma_core::{mime, DigestAlgorithm, Error, ExtraParams, Result};

/// Data size limit below which `expPolicy` selects implicit mode.
const AUTO_IMPLICIT_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CadesConfig {
    pub implicit: bool,
    /// When set, the input is already a digest computed with this algorithm.
    pub precalculated: Option<DigestAlgorithm>,
    pub signing_certificate_v2: bool,
    pub include_only_signing_certificate: bool,
    pub include_policy_on_signing_certificate: bool,
    pub include_signing_time: bool,
    pub include_content_hint: bool,
    pub content_type_oid: Option<String>,
    pub content_description: Option<String>,
    pub mime_type_attribute: Option<String>,
    pub policy: Option<AdesPolicy>,
    pub claimed_roles: Vec<String>,
    pub production_city: Option<String>,
    pub production_postal_code: Option<String>,
    pub production_country: Option<String>,
    pub baseline: bool,
}

impl CadesConfig {
    pub fn from_params(
        params: &ExtraParams,
        digest: DigestAlgorithm,
        data: Option<&[u8]>,
    ) -> Result<Self> {
        let mut p = params.clone();
        expand_policy(&mut p, PolicyFormat::Cades);
        if p.remove("__autoMode").is_some() {
            let small = data.is_some_and(|d| d.len() < AUTO_IMPLICIT_LIMIT);
            p.set("mode", if small { "implicit" } else { "explicit" });
        }
        let precalculated = p
            .get_trimmed("precalculatedHashAlgorithm")
            .map(DigestAlgorithm::parse)
            .transpose()?;
        let implicit = precalculated.is_none()
            && p.get_trimmed("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("implicit"));
        let signing_certificate_v2 = match digest {
            DigestAlgorithm::Sha1 => p.get_bool_or("signingCertificateV2", false),
            _ => true,
        };
        let content_hint = p
            .get("includeContentHintAttribute")
            .is_none_or(|v| !v.trim().eq_ignore_ascii_case("false"));
        let mime_type_attribute = if p.get_bool_or("includeMimeTypeAttribute", false) {
            Some(
                p.get_trimmed("mimeType")
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        data.map(|d| mime::detect(d).mime_type.to_string())
                            .unwrap_or_else(|| mime::DEFAULT_MIMETYPE.to_string())
                    }),
            )
        } else {
            None
        };
        let claimed_roles = p
            .get_trimmed("signerClaimedRoles")
            .map(|r| {
                r.split('|')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if let Some(oid) = p.get_trimmed("contentTypeOid") {
            if oid.parse::<const_oid::ObjectIdentifier>().is_err() {
                return Err(Error::InvalidParameter(format!(
                    "contentTypeOid no valido: {oid}"
                )));
            }
        }
        Ok(Self {
            implicit,
            precalculated,
            signing_certificate_v2,
            include_only_signing_certificate: p
                .get_bool_or("includeOnlySignningCertificate", false),
            include_policy_on_signing_certificate: !p
                .get_bool_or("doNotIncludePolicyOnSigningCertificate", false),
            include_signing_time: p
                .get("includeSigningTimeAttribute")
                .is_none_or(|v| !v.trim().eq_ignore_ascii_case("false")),
            include_content_hint: content_hint,
            content_type_oid: p.get_trimmed("contentTypeOid").map(str::to_string),
            content_description: p.get_trimmed("contentDescription").map(str::to_string),
            mime_type_attribute,
            policy: AdesPolicy::from_params(&p)?,
            claimed_roles,
            production_city: p.get_trimmed("signatureProductionCity").map(str::to_string),
            production_postal_code: p
                .get_trimmed("signatureProductionPostalCode")
                .map(str::to_string),
            production_country: p
                .get_trimmed("signatureProductionCountry")
                .map(str::to_string),
            baseline: p
                .get_trimmed("profile")
                .is_some_and(|v| v.eq_ignore_ascii_case("baseline")),
        })
    }
}
