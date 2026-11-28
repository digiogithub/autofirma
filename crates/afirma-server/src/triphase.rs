//! `SignatureService`: single triphase operations (op=pre / op=post).

use crate::forms;
use crate::Shared;
use afirma_batch::processors::{self, CryptoOp};
use afirma_batch::TriphaseData;
use afirma_core::{b64, Certificate, DigestAlgorithm, Properties, SignatureAlgorithm};
use afirma_signers::SignFormat;

fn err(n: u32, extra: Option<&str>) -> String {
    let msg = match n {
        1 => "No se ha indicado la operacion a realizar",
        2 => "No se ha indicado el identificador del documento",
        3 => "No se ha indicado el algoritmo de firma",
        4 => "No se ha indicado el formato de firma",
        5 => "No se ha indicado el certificado de usuario",
        6 => "El formato de los parametros adicionales suministrados es erroneo",
        7 => "El certificado de usuario no esta en formato X.509",
        8 => "Formato de firma no soportado",
        9 => "Error realizando la prefirma",
        10 => "Error al almacenar el documento",
        11 => "Operacion desconocida",
        12 => "Error realizando la postfirma",
        13 => "No se indicado una sub-operacion valida a realizar (firma, cofirma,...)",
        14 => "Error al recuperar el documento",
        15 => "El formato de los datos de sesion suministrados es erroneo",
        16 => "Error al generar el codigo de verificacion de las firmas",
        17 => "Error al comprobar el codigo de verificacion de las firmas",
        18 => "Error de integridad en la firma",
        19 => "El formato de los datos de operacion suministrados es erroneo",
        20 => "Algoritmo de firma no soportado",
        _ => "Error desconocido",
    };
    match extra {
        Some(e) => format!("ERR-{n}: {msg}: {e}"),
        None => format!("ERR-{n}: {msg}"),
    }
}

/// Quirk: document retrieval errors are printed as the Java exception `toString()`.
fn err14(phase: &str) -> String {
    format!(
        "es.gob.afirma.core.signers.AOTriphaseException: Error al recuperar el documento (300422: ERR-14 en la {phase}: Error al recuperar el documento)"
    )
}

pub enum Reply {
    Text(String),
    Line(String),
}

pub fn handle(shared: &Shared, body: &str) -> Reply {
    let p = forms::parse(body, true);
    let get = |k: &str| p.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let Some(op) = get("op") else {
        return Reply::Line(err(1, None));
    };
    let op_lower = op.to_ascii_lowercase();
    if op_lower != "pre" && op_lower != "post" {
        return Reply::Line(err(11, None));
    }
    let Some(cop) = get("cop").and_then(CryptoOp::parse) else {
        return Reply::Line(err(13, None));
    };
    let Some(format_name) = get("format") else {
        return Reply::Line(err(4, None));
    };
    let mut params = match get("params") {
        Some(pb) => match Properties::from_base64(pb) {
            Some(pr) => pr,
            None => return Reply::Line(err(6, None)),
        },
        None => Properties::new(),
    };
    let session = if op_lower == "post" {
        let Some(s) = get("session") else {
            return Reply::Line(err(15, None));
        };
        match b64::decode(s.trim())
            .ok()
            .and_then(|x| TriphaseData::from_xml(&x).ok())
        {
            Some(td) => Some(td),
            None => return Reply::Line(err(6, None)),
        }
    } else {
        None
    };
    let Some(cert_param) = get("cert") else {
        return Reply::Line(err(5, None));
    };
    let chain: Vec<Certificate> = match cert_param
        .split(',')
        .map(|c| {
            b64::decode(c)
                .ok()
                .and_then(|d| Certificate::from_der(&d).ok())
        })
        .collect::<Option<Vec<_>>>()
    {
        Some(c) if !c.is_empty() => c,
        _ => return Reply::Line(err(7, None)),
    };
    params.remove("validatePkcs1");
    params.set("headless", "true");
    let phase = if op_lower == "pre" {
        "prefirma"
    } else {
        "postfirma"
    };
    let mut doc = match shared
        .cfg
        .docs
        .get_document(get("doc").unwrap_or(""), &chain, &params)
    {
        Ok(d) => d,
        Err(_) => return Reply::Line(err14(phase)),
    };
    let algo_name = get("algo").unwrap_or("SHA512withRSA");
    if algo_name.to_ascii_uppercase().starts_with("MD") {
        return Reply::Line(err(20, None));
    }
    let Ok(algo) = SignatureAlgorithm::parse(algo_name) else {
        return Reply::Line(err(20, None));
    };
    let algo = match chain[0].key_algorithm() {
        Ok(k) => algo.with_key(k),
        Err(_) => return Reply::Line(err(7, None)),
    };
    let Ok(format) = SignFormat::parse(format_name) else {
        return Reply::Line(err(8, None));
    };
    // Deprecated explicit XAdES: the server signs the SHA-1 of the document.
    if format == SignFormat::Xades
        && cop == CryptoOp::Sign
        && params
            .get("mode")
            .is_some_and(|m| m.eq_ignore_ascii_case("explicit"))
    {
        doc = DigestAlgorithm::Sha1.digest(&doc);
        params.set("mimeType", "hash/sha1");
    }
    match session {
        None => {
            let mut td = match processors::pre(format, cop, &doc, &chain, algo, &params) {
                Ok(td) => td,
                Err(e) => return Reply::Line(err(9, Some(&e.to_string()))),
            };
            if let Some(k) = &shared.cfg.verification_key {
                for t in td.signs.iter_mut() {
                    t.set(afirma_batch::triphase::NEED_PRE, "true");
                }
                processors::add_hmac(&mut td, k, &chain[0]);
            }
            Reply::Text(b64::encode_url(td.to_xml().as_bytes()))
        }
        Some(td) => {
            if let Some(k) = &shared.cfg.verification_key {
                if processors::check_hmac(&td, k, &chain[0]).is_err() {
                    return Reply::Line(err(18, None));
                }
            }
            let signed = match processors::post(format, cop, &doc, &chain, algo, &params, &td) {
                Ok(s) => s,
                Err(e) => return Reply::Line(err(12, Some(&e.to_string()))),
            };
            if !params.contains("format") {
                params.set("format", format_name);
            }
            match shared
                .cfg
                .docs
                .store_document(get("doc").unwrap_or(""), &chain, &signed, &params)
            {
                Ok(newid) => Reply::Line(format!("OK NEWID={newid}")),
                Err(e) => Reply::Line(err(10, Some(&e.to_string()))),
            }
        }
    }
}
