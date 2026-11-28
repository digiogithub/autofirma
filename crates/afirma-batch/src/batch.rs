//! JSON batch: definition, server engine (`JSONBatchPresigner` / `JSONBatchPostsigner`)
//! and result log.

use crate::docmanager::DocumentManager;
use crate::processors::{self, CryptoOp};
use crate::triphase::{TriphaseData, PRE};
use afirma_core::{Certificate, Error, ExtraParams, Properties, Result, SignatureAlgorithm};
use afirma_signers::SignFormat;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignResultState {
    NotStarted,
    DoneAndSaved,
    DoneButNotSavedYet,
    DoneButSavedSkipped,
    DoneButErrorSaving,
    ErrorPre,
    ErrorPost,
    Skipped,
    SaveRollbacked,
}

impl SignResultState {
    pub fn name(self) -> &'static str {
        match self {
            Self::NotStarted => "NOT_STARTED",
            Self::DoneAndSaved => "DONE_AND_SAVED",
            Self::DoneButNotSavedYet => "DONE_BUT_NOT_SAVED_YET",
            Self::DoneButSavedSkipped => "DONE_BUT_SAVED_SKIPPED",
            Self::DoneButErrorSaving => "DONE_BUT_ERROR_SAVING",
            Self::ErrorPre => "ERROR_PRE",
            Self::ErrorPost => "ERROR_POST",
            Self::Skipped => "SKIPPED",
            Self::SaveRollbacked => "SAVE_ROLLBACKED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::NotStarted,
            Self::DoneAndSaved,
            Self::DoneButNotSavedYet,
            Self::DoneButSavedSkipped,
            Self::DoneButErrorSaving,
            Self::ErrorPre,
            Self::ErrorPost,
            Self::Skipped,
            Self::SaveRollbacked,
        ]
        .into_iter()
        .find(|r| r.name() == s)
    }
}

#[derive(Clone, Debug)]
pub struct SingleSign {
    pub id: String,
    pub datareference: Option<String>,
    pub format: SignFormat,
    pub format_name: String,
    pub operation: CryptoOp,
    pub extraparams: ExtraParams,
    pub result: SignResultState,
    pub description: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Batch {
    pub stop_on_error: bool,
    pub algorithm: SignatureAlgorithm,
    pub format_name: Option<String>,
    pub signs: Vec<SingleSign>,
}

fn parse_algorithm(s: &str) -> Result<SignatureAlgorithm> {
    // Legacy names and the original typo SHA284withECDSA.
    let fixed = s.replace("SHA284", "SHA384");
    SignatureAlgorithm::parse(&fixed)
}

fn bool_value(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// Server-side limits (`batch.maxSize`, `batch.maxDocuments`, `batch.maxReferenceSize`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub max_size: usize,
    pub max_documents: usize,
    pub max_reference_size: usize,
}

impl Batch {
    pub fn parse(json_bytes: &[u8], limits: Limits) -> Result<Self> {
        if limits.max_size > 0 && json_bytes.len() > limits.max_size {
            return Err(Error::InvalidParameter("LIMIT".into()));
        }
        let v: Value =
            serde_json::from_slice(json_bytes).map_err(|e| Error::InvalidData(e.to_string()))?;
        let algorithm = parse_algorithm(
            v.get("algorithm")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidData("El lote no define el algoritmo".into()))?,
        )?;
        let format_name = v.get("format").and_then(Value::as_str).map(str::to_string);
        let sub = v
            .get("suboperation")
            .and_then(Value::as_str)
            .unwrap_or("sign");
        let extra = v
            .get("extraparams")
            .and_then(Value::as_str)
            .and_then(Properties::from_base64)
            .unwrap_or_default();
        let signs_json = v
            .get("singlesigns")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::InvalidData("El lote no contiene firmas".into()))?;
        if limits.max_documents > 0 && signs_json.len() > limits.max_documents {
            return Err(Error::InvalidParameter("LIMIT".into()));
        }
        let mut signs = Vec::new();
        for s in signs_json {
            let id = s
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| Error::InvalidData("Firma sin id".into()))?
                .to_string();
            let fname = s
                .get("format")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or(format_name.clone())
                .unwrap_or_default();
            let format = SignFormat::parse(&fname).unwrap_or(SignFormat::Cades);
            let op_name = s.get("suboperation").and_then(Value::as_str).unwrap_or(sub);
            let operation = CryptoOp::parse(op_name)
                .ok_or_else(|| Error::InvalidData(format!("Suboperacion no valida: {op_name}")))?;
            let mut extraparams = match s.get("extraparams").and_then(Value::as_str) {
                Some(e) => Properties::from_base64(e).unwrap_or_default(),
                None => extra.clone(),
            };
            extraparams.set("headless", "true");
            extraparams.set("SignatureId", id.clone());
            extraparams.remove("profile");
            let datareference = s
                .get("datareference")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let (Some(d), true) = (&datareference, limits.max_reference_size > 0) {
                if d.len() > limits.max_reference_size {
                    return Err(Error::InvalidParameter("LIMIT".into()));
                }
            }
            let (result, description) = match s.get("result").and_then(Value::as_str) {
                Some(r) => (
                    SignResultState::parse(r).unwrap_or(SignResultState::ErrorPre),
                    s.get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                ),
                None if datareference.is_none() => {
                    return Err(Error::InvalidData(format!(
                        "La firma {id} no tiene datareference"
                    )))
                }
                None => (SignResultState::NotStarted, None),
            };
            signs.push(SingleSign {
                id,
                datareference,
                format,
                format_name: fname,
                operation,
                extraparams,
                result,
                description,
            });
        }
        Ok(Self {
            stop_on_error: bool_value(v.get("stoponerror")),
            algorithm,
            format_name,
            signs,
        })
    }
}

/// Server configuration relevant to batches.
pub struct BatchServer<'a> {
    pub docs: &'a dyn DocumentManager,
    pub hmac_key: Option<&'a str>,
    pub concurrent: bool,
    pub max_concurrent: usize,
}

fn need_pre_for_hmac(td: &mut TriphaseData, key: Option<&str>, cert: &Certificate) {
    if let Some(k) = key {
        for t in td.signs.iter_mut() {
            if t.get(PRE).is_some() {
                t.set(crate::triphase::NEED_PRE, "true");
            }
        }
        processors::add_hmac(td, k, cert);
    }
}

impl BatchServer<'_> {
    /// `/presign`: returns `{"td": {...}, "results": [...]}`.
    pub fn presign(&self, batch: &Batch, chain: &[Certificate]) -> Result<Value> {
        let format = batch
            .format_name
            .as_deref()
            .ok_or_else(|| Error::InvalidData("El lote no define formato".into()))?;
        let mut signs_td: Vec<Value> = Vec::new();
        let mut results: Vec<Value> = Vec::new();
        let mut stopped = false;
        let outcomes: Vec<std::result::Result<TriphaseData, String>> = self.map(batch, |s| {
            if s.result != SignResultState::NotStarted {
                return Err(String::new());
            }
            let doc = self
                .docs
                .get_document(
                    s.datareference.as_deref().unwrap_or(""),
                    chain,
                    &s.extraparams,
                )
                .map_err(|e| format!("No se ha podido recuperar el documento a firmar: {e}"))?;
            let mut td = processors::pre(
                s.format,
                s.operation,
                &doc,
                chain,
                batch.algorithm,
                &s.extraparams,
            )
            .map_err(|e| e.to_string())?;
            need_pre_for_hmac(&mut td, self.hmac_key, &chain[0]);
            Ok(td)
        });
        for (s, out) in batch.signs.iter().zip(outcomes) {
            if s.result != SignResultState::NotStarted {
                results.push(result_json(&s.id, s.result, s.description.as_deref()));
                continue;
            }
            if stopped {
                results.push(result_json(&s.id, SignResultState::Skipped, None));
                continue;
            }
            match out {
                Ok(td) => {
                    let mut j = td.to_json();
                    if s.format_name != format {
                        j.as_object_mut()
                            .unwrap()
                            .insert("format".into(), json!(s.format_name));
                    } else {
                        j.as_object_mut().unwrap().remove("format");
                    }
                    signs_td.push(j);
                }
                Err(e) => {
                    results.push(result_json(&s.id, SignResultState::ErrorPre, Some(&e)));
                    if batch.stop_on_error {
                        stopped = true;
                    }
                }
            }
        }
        if stopped {
            signs_td.clear();
            // Everything not already failed is skipped.
            let failed: Vec<String> = results
                .iter()
                .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_string))
                .collect();
            for s in &batch.signs {
                if !failed.contains(&s.id) {
                    results.push(result_json(&s.id, SignResultState::Skipped, None));
                }
            }
        }
        let mut out = Map::new();
        if !signs_td.is_empty() {
            out.insert("td".into(), json!({"format": format, "signs": signs_td}));
        }
        if !results.is_empty() {
            out.insert("results".into(), Value::Array(results));
        }
        Ok(Value::Object(out))
    }

    /// `/postsign`: returns the result log text (built like the original, by hand).
    pub fn postsign(
        &self,
        batch: &Batch,
        chain: &[Certificate],
        session: &TriphaseData,
    ) -> Result<String> {
        let mut states: Vec<(SignResultState, Option<String>)> = batch
            .signs
            .iter()
            .map(|s| (s.result, s.description.clone()))
            .collect();
        let outcomes: Vec<std::result::Result<Vec<u8>, (SignResultState, String)>> =
            self.map(batch, |s| {
                if s.result != SignResultState::NotStarted {
                    return Err((s.result, s.description.clone().unwrap_or_default()));
                }
                let td = TriphaseData {
                    format: session.format.clone(),
                    signs: session.for_sign(&s.id),
                };
                if td.signs.is_empty() {
                    return Err((SignResultState::ErrorPre, "Error en la prefirma".into()));
                }
                if let Some(k) = self.hmac_key {
                    processors::check_hmac(&td, k, &chain[0]).map_err(|_| {
                        (
                            SignResultState::ErrorPost,
                            "Error en la verificacion de los PKCS#1 de las firmas recibidas".into(),
                        )
                    })?;
                }
                let doc = self
                    .docs
                    .get_document(
                        s.datareference.as_deref().unwrap_or(""),
                        chain,
                        &s.extraparams,
                    )
                    .map_err(|e| (SignResultState::ErrorPost, e.to_string()))?;
                processors::post(
                    s.format,
                    s.operation,
                    &doc,
                    chain,
                    batch.algorithm,
                    &s.extraparams,
                    &td,
                )
                .map_err(|e| (SignResultState::ErrorPost, e.to_string()))
            });
        let mut error = false;
        let mut saved = Vec::new();
        for (i, (s, out)) in batch.signs.iter().zip(outcomes).enumerate() {
            if s.result != SignResultState::NotStarted {
                continue;
            }
            if error && batch.stop_on_error {
                states[i] = (SignResultState::Skipped, None);
                continue;
            }
            match out {
                Ok(signature) => {
                    let mut p = s.extraparams.clone();
                    if !p.contains("format") {
                        p.set("format", s.format_name.clone());
                    }
                    match self.docs.store_document(
                        s.datareference.as_deref().unwrap_or(""),
                        chain,
                        &signature,
                        &p,
                    ) {
                        Ok(_) => {
                            states[i] = (SignResultState::DoneAndSaved, None);
                            saved.push(i);
                        }
                        Err(e) => {
                            states[i] = (
                                SignResultState::DoneButErrorSaving,
                                Some(format!("No se pudo guardar la firma: {e}")),
                            );
                            error = true;
                        }
                    }
                }
                Err((st, d)) => {
                    states[i] = (st, Some(d));
                    error = true;
                }
            }
        }
        if error && batch.stop_on_error {
            for i in saved {
                let s = &batch.signs[i];
                let mut p = s.extraparams.clone();
                p.set("format", s.format_name.clone());
                if self
                    .docs
                    .rollback(s.datareference.as_deref().unwrap_or(""), chain, &p)
                    .unwrap_or(false)
                {
                    states[i] = (SignResultState::SaveRollbacked, None);
                }
            }
        }
        Ok(result_log(
            batch.signs.iter().map(|s| s.id.as_str()).zip(states.iter()),
        ))
    }

    /// Runs `f` over the signs, concurrently when configured.
    fn map<T: Send>(&self, batch: &Batch, f: impl Fn(&SingleSign) -> T + Sync) -> Vec<T> {
        if !self.concurrent || batch.signs.len() < 2 {
            return batch.signs.iter().map(&f).collect();
        }
        let n = self.max_concurrent.max(1);
        let mut out: Vec<Option<T>> = (0..batch.signs.len()).map(|_| None).collect();
        for (chunk_idx, chunk) in batch.signs.chunks(n).enumerate() {
            let results: Vec<T> = std::thread::scope(|sc| {
                let handles: Vec<_> = chunk.iter().map(|s| sc.spawn(|| f(s))).collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("batch worker panicked"))
                    .collect()
            });
            for (j, r) in results.into_iter().enumerate() {
                out[chunk_idx * n + j] = Some(r);
            }
        }
        out.into_iter().map(Option::unwrap).collect()
    }
}

fn result_json(id: &str, state: SignResultState, description: Option<&str>) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(id));
    o.insert("result".into(), json!(state.name()));
    if let Some(d) = description.filter(|d| !d.is_empty()) {
        o.insert("description".into(), json!(d));
    }
    Value::Object(o)
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `{"signs":[{"id":"X", "result":"DONE_AND_SAVED"}, ...]}` with the original separators.
pub fn result_log<'a>(
    items: impl Iterator<Item = (&'a str, &'a (SignResultState, Option<String>))>,
) -> String {
    let parts: Vec<String> = items
        .map(|(id, (st, d))| {
            let mut s = format!("{{\"id\":\"{}\", \"result\":\"{}\"", escape(id), st.name());
            if let Some(d) = d {
                s.push_str(&format!(", \"description\":\"{}\"", escape(d)));
            }
            s.push('}');
            s
        })
        .collect();
    format!("{{\"signs\":[{}]}}", parts.join(", "))
}
