//! FacturaE signatures (`AOFacturaESigner`): XAdES Enveloped with the FacturaE policy.

use crate::xades;
use crate::xml::Document;
use afirma_core::{Error, ExtraParams, Result, SignatureAlgorithm, SignerKey};

pub const POLICY_31: &str =
    "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf";
pub const POLICY_31_HASH: &str = "Ohixl6upD6av8N7pEvDABhEL6hM=";
pub const POLICY_30: &str =
    "http://www.facturae.es/politica de firma formato facturae/politica de firma formato facturae v3_0.pdf";
pub const POLICY_30_HASH: &str = "xmfh8D/Ec/hHeE1IB4zPd61zHIY=";

const ALLOWED: &[&str] = &[
    "signatureProductionCity",
    "signatureProductionProvince",
    "signatureProductionPostalCode",
    "signatureProductionCountry",
    "xadesNamespace",
    "signedPropertiesTypeUrl",
    "policyIdentifier",
    "policyIdentifierHash",
    "policyIdentifierHashAlgorithm",
    "policyDescription",
    "policyQualifier",
    "signerClaimedRoles",
    "SignatureId",
];

const ROLES: &[&str] = &[
    "emisor",
    "receptor",
    "tercero",
    "supplier",
    "customer",
    "third party",
];

/// `true` when the XML is a FacturaE invoice (root `Facturae` with FileHeader/Parties/Invoices).
pub fn is_invoice(data: &[u8]) -> bool {
    let Ok(doc) = Document::parse(data) else {
        return false;
    };
    let Some((_, local)) = doc.expanded_name(doc.root) else {
        return false;
    };
    if local != "Facturae" {
        return false;
    }
    let names: Vec<String> = doc
        .element_children(doc.root)
        .filter_map(|c| doc.expanded_name(c).map(|(_, l)| l))
        .collect();
    ["FileHeader", "Parties", "Invoices"]
        .iter()
        .all(|n| names.iter().any(|x| x == n))
}

pub fn is_signed_invoice(data: &[u8]) -> bool {
    is_invoice(data) && xades::is_xades(data)
}

fn facturae_params(params: &ExtraParams) -> Result<ExtraParams> {
    let mut p: ExtraParams = params.iter().filter(|(k, _)| ALLOWED.contains(k)).collect();
    p.set("format", "XAdES Enveloped");
    p.set("facturaeSign", "true");
    match params.get_trimmed("facturaePolicy").unwrap_or("3.1") {
        _ if p.contains("policyIdentifier") => {}
        "3.0" => {
            p.set("policyIdentifier", POLICY_30);
            p.set("policyIdentifierHash", POLICY_30_HASH);
            p.set("policyIdentifierHashAlgorithm", "SHA1");
        }
        _ => {
            p.set("policyIdentifier", POLICY_31);
            p.set("policyIdentifierHash", POLICY_31_HASH);
            p.set("policyIdentifierHashAlgorithm", "SHA1");
        }
    }
    let role = p
        .get_trimmed("signerClaimedRoles")
        .unwrap_or("emisor")
        .to_string();
    if !ROLES.iter().any(|r| r.eq_ignore_ascii_case(&role)) {
        return Err(Error::InvalidParameter(format!(
            "Rol de firmante no valido para FacturaE: {role}"
        )));
    }
    p.set("signerClaimedRoles", role);
    Ok(p)
}

fn check(data: &[u8]) -> Result<()> {
    if !is_invoice(data) {
        return Err(Error::InvalidData(
            "Los datos no son una factura electronica".into(),
        ));
    }
    if xades::is_xades(data) {
        return Err(Error::InvalidData("La factura ya esta firmada".into()));
    }
    Ok(())
}

pub fn presign(
    data: &[u8],
    chain: &[afirma_core::Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    time: time::OffsetDateTime,
) -> Result<xades::XadesPreSign> {
    check(data)?;
    xades::presign_sign(data, chain, algo, &facturae_params(params)?, time)
}

pub fn sign(
    data: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    check(data)?;
    xades::sign(data, key, algo, &facturae_params(params)?)
}
