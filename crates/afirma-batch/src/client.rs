//! Triphase and batch clients (`AO*TriPhaseSigner`, `BatchSigner`).

use crate::processors::CryptoOp;
use crate::triphase::{TriphaseData, NEED_PRE, PK1, PRE};
use afirma_core::{b64, Error, ExtraParams, Result, SignatureAlgorithm, SignerKey};
use serde_json::Value;
use std::time::Duration;

fn post(url: &str, body: &str, timeout: Option<Duration>) -> Result<(u16, String)> {
    let mut cfg = ureq::Agent::config_builder().http_status_as_error(false);
    if let Some(t) = timeout {
        cfg = cfg.timeout_global(Some(t));
    }
    let agent: ureq::Agent = cfg.build().into();
    let mut resp = agent
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body)
        .map_err(|e| Error::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(512 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| Error::Network(e.to_string()))?;
    Ok((status, text))
}

/// Signs every `PRE` with the local key and adds `PK1` (`TriphaseDataSigner.doSign`).
pub fn sign_presigns(
    td: &mut TriphaseData,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
) -> Result<()> {
    if td.signs.is_empty() {
        return Err(Error::InvalidData(
            "No se han recibido prefirmas que firmar".into(),
        ));
    }
    for (i, t) in td.signs.iter_mut().enumerate() {
        let pre = t.get(PRE).ok_or_else(|| {
            Error::InvalidData(format!("El servidor no ha devuelto la prefirma numero {i}"))
        })?;
        let data = b64::decode(pre)
            .map_err(|e| Error::InvalidData(format!("Error decodificando la prefirma: {e}")))?;
        let sig = key.sign(algo.digest, &data)?;
        t.set(PK1, b64::encode(&sig));
        if !t
            .get(NEED_PRE)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            t.remove(PRE);
        }
    }
    Ok(())
}

fn certs_param(key: &dyn SignerKey, sep: &str, only_signing: bool) -> String {
    let chain = key.certificate_chain();
    let certs = if only_signing { &chain[..1] } else { chain };
    certs
        .iter()
        .map(|c| b64::encode_url(c.der()))
        .collect::<Vec<_>>()
        .join(sep)
}

fn server_error(text: &str) -> Error {
    Error::Network(format!(
        "El servidor trifasico devolvio un error: {}",
        text.trim()
    ))
}

/// Single triphase operation against a `SignatureService` (ours or the original).
/// Returns the signature (the decoded `NEWID` with the default document manager).
pub fn triphase_sign(
    server_url: &str,
    format_name: &str,
    op: CryptoOp,
    data: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let mut p = params.clone();
    let doc = p
        .remove("documentId")
        .unwrap_or_else(|| b64::encode_url(data));
    p.remove("serverUrl");
    let only = p.get_bool_or("includeOnlySignningCertificate", false);
    let cop = match op {
        CryptoOp::Sign => "sign",
        CryptoOp::Cosign => "cosign",
        CryptoOp::Countersign => "countersign",
    };
    let certs = certs_param(key, ",", only);
    let params_b64 = if p.is_empty() {
        None
    } else {
        Some(b64::encode_url(p.store().as_bytes()))
    };
    let mut body = format!(
        "op=pre&cop={cop}&format={format_name}&algo={}&cert={certs}&doc={doc}",
        algo.name()
    );
    if let Some(pb) = &params_b64 {
        body.push_str(&format!("&params={pb}"));
    }
    let (_, text) = post(server_url, &body, None)?;
    if text.len() <= 8 {
        return Err(server_error(&text));
    }
    if text.starts_with("ERR-") {
        return Err(server_error(&text));
    }
    let xml = b64::decode(text.trim()).map_err(|_| server_error(&text))?;
    let mut td = TriphaseData::from_xml(&xml)?;
    sign_presigns(&mut td, key, algo)?;
    let session = b64::encode_url(td.to_xml().as_bytes());
    let mut body = format!(
        "op=post&cop={cop}&format={format_name}&algo={}&cert={certs}",
        algo.name()
    );
    if let Some(pb) = &params_b64 {
        body.push_str(&format!("&params={pb}"));
    }
    body.push_str(&format!("&session={session}&doc={doc}"));
    let (_, text) = post(server_url, &body, None)?;
    let t = text.trim();
    if !t.starts_with("OK") {
        return Err(server_error(t));
    }
    let newid = t.get("OK NEWID=".len()..).unwrap_or("");
    b64::decode(newid).map_err(|e| Error::InvalidData(format!("NEWID no valido: {e}")))
}

/// JSON batch against `presign`/`postsign` services. Returns the result log JSON text.
pub fn sign_batch(
    batch_json: &[u8],
    presign_url: &str,
    postsign_url: &str,
    key: &dyn SignerKey,
) -> Result<String> {
    let v: Value =
        serde_json::from_slice(batch_json).map_err(|e| Error::InvalidData(e.to_string()))?;
    let algo = v
        .get("algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidData("El lote no define el algoritmo".into()))
        .and_then(|a| SignatureAlgorithm::parse(&a.replace("SHA284", "SHA384")))?
        .with_key(key.key_algorithm()?);
    let certs = certs_param(key, ";", false);
    let mut json_b64 = b64::encode_url(batch_json);
    let body = format!("json={json_b64}&certs={certs}");
    let (status, text) = post(presign_url, &body, Some(Duration::from_secs(240)))?;
    if status >= 400 {
        return Err(Error::Network(format!(
            "HTTP {status} en la prefirma del lote: {text}"
        )));
    }
    let pre: Value = serde_json::from_str(&text)
        .map_err(|e| Error::InvalidData(format!("Respuesta de prefirma no valida: {e}")))?;
    let results = pre
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(td_json) = pre.get("td") else {
        return Ok(serde_json::json!({ "signs": results }).to_string());
    };
    // Mark failed signs in the batch sent to postsign.
    if !results.is_empty() {
        let mut b = v.clone();
        if let Some(signs) = b.get_mut("singlesigns").and_then(Value::as_array_mut) {
            for s in signs.iter_mut() {
                let id = s
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(r) = results
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(id.as_str()))
                {
                    let o = s.as_object_mut().unwrap();
                    for k in ["datareference", "format", "suboperation", "extraparams"] {
                        o.remove(k);
                    }
                    o.insert(
                        "result".into(),
                        r.get("result").cloned().unwrap_or(Value::Null),
                    );
                    if let Some(d) = r.get("description") {
                        o.insert("description".into(), d.clone());
                    }
                }
            }
        }
        json_b64 = b64::encode_url(b.to_string().as_bytes());
    }
    let mut td = TriphaseData::from_json(td_json)?;
    sign_presigns(&mut td, key, algo)?;
    let tridata = b64::encode_url(td.to_json().to_string().as_bytes());
    let body = format!("json={json_b64}&certs={certs}&tridata={tridata}");
    let (status, text) = post(postsign_url, &body, Some(Duration::from_secs(240)))?;
    if status >= 400 {
        return Err(Error::Network(format!(
            "HTTP {status} en la postfirma del lote: {text}"
        )));
    }
    Ok(text)
}
