//! Server-side triphase processors (`afirma-server-triphase-signer-core` processors).
//!
//! `pre` builds the data the client signs (`PRE`) plus whatever the server needs back in
//! `post`; the client only adds `PK1` (and drops `PRE` unless `NEED_PRE=true`).

use crate::triphase::{TriSign, TriphaseData, NEED_DATA, NEED_PRE, PK1, PRE};
use afirma_core::{b64, Certificate, Error, ExtraParams, Result, SignatureAlgorithm};
use afirma_signers::{cades, facturae, pades, xades, CounterSignTarget, SignFormat};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoOp {
    Sign,
    Cosign,
    Countersign,
}

impl CryptoOp {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sign" => Some(Self::Sign),
            "cosign" => Some(Self::Cosign),
            "countersign" => Some(Self::Countersign),
            _ => None,
        }
    }
}

pub fn signature_id(params: &ExtraParams) -> String {
    params
        .get("SignatureId")
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

fn pk1(t: &TriSign) -> Result<Vec<u8>> {
    b64::decode(
        t.get(PK1)
            .ok_or_else(|| Error::InvalidData("No se ha recibido la firma PKCS#1 (PK1)".into()))?,
    )
    .map_err(|e| Error::InvalidData(e.to_string()))
}

fn pre_bytes(t: &TriSign) -> Result<Vec<u8>> {
    b64::decode(
        t.get(PRE)
            .ok_or_else(|| Error::InvalidData("No se ha recibido la prefirma (PRE)".into()))?,
    )
    .map_err(|e| Error::InvalidData(e.to_string()))
}

fn target(params: &ExtraParams) -> CounterSignTarget {
    CounterSignTarget::from_param(params.get("target"))
}

pub fn pre(
    format: SignFormat,
    op: CryptoOp,
    doc: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<TriphaseData> {
    let id = signature_id(params);
    let mut td = TriphaseData {
        format: Some(format.name().to_string()),
        signs: Vec::new(),
    };
    let one = |pre: &[u8], need_data: bool| {
        let mut t = TriSign::new(id.clone());
        t.set(PRE, b64::encode(pre));
        t.set(NEED_PRE, "true");
        if need_data {
            t.set(NEED_DATA, "true");
        }
        t
    };
    match (format, op) {
        (SignFormat::Cades, CryptoOp::Sign) => {
            let p = cades::presign_sign(doc, chain, algo, params, now())?;
            let implicit =
                cades::CadesConfig::from_params(params, algo.digest, Some(doc))?.implicit;
            td.signs.push(one(&p.signed_attributes, implicit));
        }
        (SignFormat::Cades, CryptoOp::Cosign) => {
            let p = cades::presign_cosign(doc, None, chain, algo, params, now())?;
            td.signs.push(one(&p.signed_attributes, true));
        }
        (SignFormat::Cades, CryptoOp::Countersign) => {
            for (i, p) in
                cades::presign_countersign(doc, target(params), chain, algo, params, now())?
                    .iter()
                    .enumerate()
            {
                let mut t = one(&p.signed_attributes, true);
                t.signid = Some(format!("{id}-{i}"));
                td.signs.push(t);
            }
        }
        (SignFormat::Pades, CryptoOp::Sign | CryptoOp::Cosign) => {
            let p = pades::presign(doc, chain, algo, params, None)?;
            let mut t = one(&p.signed_attributes, false);
            t.set("TIME", p.time_ms.to_string());
            t.set("PID", b64::encode(&p.file_id));
            td.signs.push(t);
        }
        (SignFormat::Xades | SignFormat::FacturaE, _) => {
            let p = match (format, op) {
                (SignFormat::FacturaE, CryptoOp::Sign) => {
                    facturae::presign(doc, chain, algo, params, now())?
                }
                (SignFormat::FacturaE, _) => {
                    return Err(Error::UnsupportedOperation(
                        "FacturaE solo admite firma".into(),
                    ))
                }
                (_, CryptoOp::Sign) => xades::presign_sign(doc, chain, algo, params, now())?,
                (_, CryptoOp::Cosign) => xades::presign_cosign(doc, chain, algo, params, now())?,
                (_, CryptoOp::Countersign) => {
                    xades::presign_countersign(doc, target(params), chain, algo, params, now())?
                }
            };
            for (i, si) in p.signed_infos.iter().enumerate() {
                let mut t = TriSign::new(id.clone());
                if p.signed_infos.len() > 1 {
                    t.signid = Some(format!("{id}-{i}"));
                }
                t.set(PRE, b64::encode(si));
                if i == 0 {
                    t.set("BASE", b64::encode(p.base.as_bytes()));
                    if let Some(enc) = &p.encoding {
                        t.set("ENCODING", enc.clone());
                    }
                }
                td.signs.push(t);
            }
        }
        (SignFormat::Pkcs1, CryptoOp::Sign) => {
            td.signs.push(one(doc, false));
        }
        (f, o) => {
            return Err(Error::UnsupportedOperation(format!(
                "{} {:?} en trifasica",
                f.name(),
                o
            )))
        }
    }
    Ok(td)
}

pub fn post(
    format: SignFormat,
    op: CryptoOp,
    doc: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    session: &TriphaseData,
) -> Result<Vec<u8>> {
    let first = session
        .signs
        .first()
        .ok_or_else(|| Error::InvalidData("No se han recibido firmas en la sesion".into()))?;
    match (format, op) {
        (SignFormat::Cades, CryptoOp::Sign) => {
            let pre = cades::PreSignItem {
                signed_attributes: pre_bytes(first)?,
            };
            cades::postsign_sign(doc, chain, algo, params, &pre, &pk1(first)?)
        }
        (SignFormat::Cades, CryptoOp::Cosign) => {
            let pre = cades::PreSignItem {
                signed_attributes: pre_bytes(first)?,
            };
            cades::postsign_cosign(doc, chain, algo, params, &pre, &pk1(first)?)
        }
        (SignFormat::Cades, CryptoOp::Countersign) => {
            let signed = session
                .signs
                .iter()
                .map(|t| {
                    Ok((
                        cades::PreSignItem {
                            signed_attributes: pre_bytes(t)?,
                        },
                        pk1(t)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            cades::postsign_countersign(doc, target(params), chain, algo, params, &signed)
        }
        (SignFormat::Pades, CryptoOp::Sign | CryptoOp::Cosign) => {
            let time_ms = first
                .get("TIME")
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| Error::InvalidData("Falta TIME en la sesion PAdES".into()))?;
            let file_id = b64::decode(first.get("PID").unwrap_or(""))
                .map_err(|e| Error::InvalidData(e.to_string()))?;
            let pre = pades::PadesPreSign {
                signed_attributes: pre_bytes(first)?,
                time_ms,
                file_id,
            };
            pades::postsign(doc, chain, algo, params, &pre, &pk1(first)?)
        }
        (SignFormat::Xades | SignFormat::FacturaE, _) => {
            let base = b64::decode(
                first
                    .get("BASE")
                    .ok_or_else(|| Error::InvalidData("Falta BASE en la sesion XAdES".into()))?,
            )
            .map_err(|e| Error::InvalidData(e.to_string()))?;
            let pre = xades::XadesPreSign {
                base: String::from_utf8(base).map_err(|e| Error::InvalidData(e.to_string()))?,
                encoding: first.get("ENCODING").map(str::to_string),
                signed_infos: vec![Vec::new(); session.signs.len()],
            };
            let pk1s = session.signs.iter().map(pk1).collect::<Result<Vec<_>>>()?;
            xades::postsign(&pre, &pk1s)
        }
        (SignFormat::Pkcs1, CryptoOp::Sign) => pk1(first),
        (f, o) => Err(Error::UnsupportedOperation(format!(
            "{} {:?} en trifasica",
            f.name(),
            o
        ))),
    }
}

/// Integrity code of a presignature (`verification.key`): HmacSHA256(key) over
/// PRE (UTF-8) || key (UTF-8) || DER of the signing certificate.
pub fn hmac(key: &str, pre_b64: &str, cert: &Certificate) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).expect("any key length");
    mac.update(pre_b64.as_bytes());
    mac.update(key.as_bytes());
    mac.update(cert.der());
    b64::encode(&mac.finalize().into_bytes())
}

pub fn add_hmac(td: &mut TriphaseData, key: &str, cert: &Certificate) {
    for t in td.signs.iter_mut() {
        if let Some(pre) = t.get(PRE).map(str::to_string) {
            t.set(crate::triphase::HMAC, hmac(key, &pre, cert));
        }
    }
}

/// Checks the HMAC of every TriSign that kept its PRE.
pub fn check_hmac(td: &TriphaseData, key: &str, cert: &Certificate) -> Result<()> {
    for t in &td.signs {
        if let Some(pre) = t.get(PRE) {
            if t.get(crate::triphase::HMAC) != Some(hmac(key, pre, cert).as_str()) {
                return Err(Error::InvalidSignature(
                    "Error de integridad en la firma".into(),
                ));
            }
        }
    }
    Ok(())
}
