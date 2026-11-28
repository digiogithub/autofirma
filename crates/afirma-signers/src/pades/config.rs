//! PAdES options from extraParams (`PdfExtraParams`).

use crate::policy::{expand_policy, PolicyFormat};
use afirma_core::{Error, ExtraParams, Result};

pub const DEFAULT_RESERVED_SIZE: usize = 27000;
pub const DEFAULT_LAYER2_TEXT: &str =
    "Firmado por $$SUBJECTCN$$\nFecha: $$SIGNDATE=dd/MM/yyyy HH:mm:ss z$$";

#[derive(Clone, Debug)]
pub struct Visible {
    /// 1-based page; negative values count from the end.
    pub page: i64,
    pub llx: f32,
    pub lly: f32,
    pub urx: f32,
    pub ury: f32,
    pub text: String,
    pub font_family: u8,
    pub font_size: f32,
    pub font_style: u8,
    pub font_color: String,
    pub rotation: i64,
}

#[derive(Clone, Debug)]
pub struct PadesConfig {
    pub sub_filter: String,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    pub reserved_size: usize,
    pub field_name: Option<String>,
    pub visible: Option<Visible>,
    pub allow_signing_certified: bool,
    /// Parameters forwarded to the embedded CMS (policy, signingCertificateV2, ...).
    pub cms_params: ExtraParams,
}

fn float(p: &ExtraParams, k: &str) -> Result<Option<f32>> {
    p.get_trimmed(k)
        .map(|v| {
            v.parse::<f32>()
                .map_err(|_| Error::InvalidParameter(format!("{k}={v}")))
        })
        .transpose()
}

impl PadesConfig {
    pub fn from_params(params: &ExtraParams) -> Result<Self> {
        let mut p = params.clone();
        expand_policy(&mut p, PolicyFormat::Pades);
        let baseline = p
            .get_trimmed("profile")
            .is_some_and(|v| v.eq_ignore_ascii_case("baseline"));
        let mut sub_filter = p
            .get_trimmed("signatureSubFilter")
            .unwrap_or("ETSI.CAdES.detached")
            .to_string();
        if baseline || p.contains("policyIdentifier") {
            sub_filter = "ETSI.CAdES.detached".into();
        }
        if sub_filter != "ETSI.CAdES.detached" && sub_filter != "adbe.pkcs7.detached" {
            return Err(Error::InvalidParameter(format!(
                "signatureSubFilter no soportado: {sub_filter}"
            )));
        }
        let mut reason = p.get_trimmed("signReason").map(str::to_string);
        if p.contains("policyIdentifier") {
            reason = None;
        }
        let rect = (
            float(&p, "signaturePositionOnPageLowerLeftX")?,
            float(&p, "signaturePositionOnPageLowerLeftY")?,
            float(&p, "signaturePositionOnPageUpperRightX")?,
            float(&p, "signaturePositionOnPageUpperRightY")?,
        );
        let visible = match rect {
            (Some(llx), Some(lly), Some(urx), Some(ury)) => {
                let page = match p
                    .get_trimmed("signaturePages")
                    .or(p.get_trimmed("signaturePage"))
                {
                    None => -1,
                    Some(v)
                        if v.eq_ignore_ascii_case("all") || v.eq_ignore_ascii_case("append") =>
                    {
                        return Err(Error::UnsupportedOperation(format!("signaturePage={v}")))
                    }
                    Some(v) => v
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| Error::InvalidParameter(format!("signaturePage={v}")))?,
                };
                Some(Visible {
                    page,
                    llx: llx.min(urx),
                    lly: lly.min(ury),
                    urx: llx.max(urx),
                    ury: lly.max(ury),
                    text: p.get("layer2Text").map(str::to_string).unwrap_or_else(|| {
                        let mut t = DEFAULT_LAYER2_TEXT.to_string();
                        if reason.is_some() {
                            t.push_str("\nMotivo: $$REASON$$");
                        }
                        if p.contains("signatureProductionCity") {
                            t.push_str("\nLugar de firma: $$LOCATION$$");
                        }
                        t
                    }),
                    font_family: p
                        .get_trimmed("layer2FontFamily")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    font_size: p
                        .get_trimmed("layer2FontSize")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(12.0),
                    font_style: p
                        .get_trimmed("layer2FontStyle")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                    font_color: p
                        .get_trimmed("layer2FontColor")
                        .unwrap_or("black")
                        .to_string(),
                    rotation: p
                        .get_trimmed("signatureRotation")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                })
            }
            _ => None,
        };
        let reserved_size = p
            .get_trimmed("signReservedSize")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_RESERVED_SIZE);
        Ok(Self {
            sub_filter,
            reason,
            location: p.get_trimmed("signatureProductionCity").map(str::to_string),
            contact: p.get_trimmed("signerContact").map(str::to_string),
            reserved_size,
            field_name: p.get_trimmed("signatureField").map(str::to_string),
            visible,
            allow_signing_certified: p.get_bool_or("allowSigningCertifiedPdfs", false),
            cms_params: p,
        })
    }
}
