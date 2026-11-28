//! Signature policy parameters (`policyIdentifier`, ...) and `expPolicy` expansion.

use afirma_core::{DigestAlgorithm, Error, ExtraParams, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdesPolicy {
    /// OID (possibly prefixed with `urn:oid:`) or URL.
    pub identifier: String,
    /// Base64 hash of the policy document, `None` when not given.
    pub hash: Option<String>,
    pub hash_algorithm: Option<DigestAlgorithm>,
    pub qualifier: Option<String>,
    pub description: Option<String>,
}

/// Format family, used to pick the per-format policy hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyFormat {
    Cades,
    Xades,
    Pades,
}

pub const AGE_19_OID: &str = "urn:oid:2.16.724.1.3.1.1.2.1.9";
pub const AGE_19_HASH: &str = "G7roucf600+f03r/o0bAOQ6WAs0=";
pub const AGE_18_OID: &str = "urn:oid:2.16.724.1.3.1.1.2.1.8";
pub const AGE_18_HASH_XADES: &str = "V8lVVNGDCPen6VELRD1Ja8HARFk=";
pub const AGE_18_HASH_CADES: &str = "7SxX3erFuH31TvAw9LZ70N7p1vA=";
pub const AGE_QUALIFIER: &str = "https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf";

/// Expands `expPolicy=FirmaAGE|FirmaAGE18` into explicit policy parameters
/// (`ExtraParamsProcessor.expandProperties`). Explicit parameters already present are kept.
pub fn expand_policy(params: &mut ExtraParams, format: PolicyFormat) {
    let Some(exp) = params.remove("expPolicy") else {
        return;
    };
    let (oid, hash) = match exp.trim() {
        "FirmaAGE" => (AGE_19_OID, AGE_19_HASH),
        "FirmaAGE18" if format == PolicyFormat::Xades => (AGE_18_OID, AGE_18_HASH_XADES),
        "FirmaAGE18" => (AGE_18_OID, AGE_18_HASH_CADES),
        _ => return,
    };
    if format == PolicyFormat::Pades && exp.trim() != "FirmaAGE" {
        return;
    }
    params.set("policyIdentifier", oid);
    params.set("policyIdentifierHash", hash);
    params.set("policyIdentifierHashAlgorithm", "SHA1");
    params.set("policyQualifier", AGE_QUALIFIER);
    match format {
        PolicyFormat::Cades => {
            if !params.contains("mode") {
                // Resolved by the caller with the data size (implicit below 1 MB).
                params.set("__autoMode", "true");
            }
        }
        PolicyFormat::Xades => {
            let f = params.get("format").unwrap_or("").to_string();
            if f != "XAdES Detached" && f != "XAdES Enveloped" {
                params.set("format", "XAdES Detached");
            }
        }
        PolicyFormat::Pades => {
            params.set("signatureSubFilter", "ETSI.CAdES.detached");
        }
    }
    params.remove("profile");
}

impl AdesPolicy {
    /// Reads the policy parameters. Returns `None` when no `policyIdentifier` is set.
    pub fn from_params(params: &ExtraParams) -> Result<Option<Self>> {
        let Some(identifier) = params.get_trimmed("policyIdentifier") else {
            return Ok(None);
        };
        let hash = params
            .get_trimmed("policyIdentifierHash")
            .filter(|h| *h != "0")
            .map(str::to_string);
        let hash_algorithm = params
            .get_trimmed("policyIdentifierHashAlgorithm")
            .map(DigestAlgorithm::parse)
            .transpose()?;
        if let Some(h) = &hash {
            if hash_algorithm.is_none() {
                return Err(Error::InvalidParameter(
                    "Si se indica la huella digital de la politica es obligatorio indicar tambien el algoritmo"
                        .into(),
                ));
            }
            if afirma_core::b64::decode(h).is_err() {
                return Err(Error::InvalidParameter(
                    "La huella digital de la politica debe estar en formato Base64".into(),
                ));
            }
        }
        if hash.is_none() && !identifier.contains("://") {
            return Err(Error::InvalidParameter(
                "Si no se indica la huella digital de la politica es necesario que el identificador sea una URL accesible universalmente"
                    .into(),
            ));
        }
        Ok(Some(Self {
            identifier: identifier.to_string(),
            hash,
            hash_algorithm,
            qualifier: params.get_trimmed("policyQualifier").map(str::to_string),
            description: params.get_trimmed("policyDescription").map(str::to_string),
        }))
    }

    /// Identifier without the `urn:oid:` prefix (CAdES uses the bare OID).
    pub fn bare_oid(&self) -> String {
        let lower = self.identifier.to_ascii_lowercase();
        lower.strip_prefix("urn:oid:").unwrap_or(&lower).to_string()
    }
}
