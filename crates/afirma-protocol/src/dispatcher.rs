//! Execution of `afirma://` operations (`ProtocolInvocationLauncher*`).

use crate::cipher::ServerCipher;
use crate::errors::{self, ProtocolError};
use crate::url::{self, Operation, Request};
use crate::version::ProtocolVersion;
use crate::{data, servlet};
use afirma_core::filters::CertFilter;
use afirma_core::{b64, ExtraParams, Properties, SignatureAlgorithm};
use afirma_keystore::{KeyEntry, KeyStore};
use afirma_signers::{format as ops, CounterSignTarget, SignFormat};
use std::sync::{Arc, Mutex};

/// Version reported to pages (`mcv` checks). Mirrors the latest original release supported.
pub const APP_VERSION: &str = "1.9.2";

/// Dialogs and user decisions. The desktop app implements it with windows; headless users
/// (CLI, tests) implement it with fixed choices.
pub trait Interaction: Send + Sync {
    /// Chooses a certificate among the filtered entries. `Err(CANCELLED)` when cancelled.
    fn select_certificate(
        &self,
        entries: &[KeyEntry],
        allow_external_stores: bool,
    ) -> Result<KeyEntry, ProtocolError>;
    /// Asks the user for files to sign or load. Returns (file name, content).
    fn load_files(&self, req: &FileRequest) -> Result<Vec<(String, Vec<u8>)>, ProtocolError>;
    /// Saves data chosen by the page.
    fn save_file(&self, req: &FileRequest, data: &[u8]) -> Result<(), ProtocolError>;
}

/// Opens keystores by the name given in `keystore`/`ksb64` (`PKCS12`, `PKCS11`, ...).
pub trait KeyStoreProvider: Send + Sync {
    fn open(
        &self,
        name: Option<&str>,
        lib: Option<&str>,
    ) -> Result<Box<dyn KeyStore>, ProtocolError>;
}

#[derive(Clone, Debug, Default)]
pub struct FileRequest {
    pub title: Option<String>,
    pub filename: Option<String>,
    pub extensions: Vec<String>,
    pub description: Option<String>,
    pub multiple: bool,
    pub current_dir: Option<String>,
}

/// Channel the request arrived through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// WebSocket/socket: the result is returned to the caller.
    Local,
    /// Launched by URL: the result goes to the intermediate server (`id` + `stservlet`).
    Servlet,
}

pub struct Dispatcher {
    ui: Arc<dyn Interaction>,
    stores: Arc<dyn KeyStoreProvider>,
    sticky: Mutex<Option<KeyEntry>>,
}

struct Outcome {
    /// Fields joined with `|` (each may be ciphered).
    fields: Vec<Vec<u8>>,
    /// Plain text responses (`OK`, ...) are not ciphered nor encoded.
    plain: Option<String>,
    /// Base64 variant for the fields: URL-safe (sign, selectcert) or standard (batch, load).
    url_safe: bool,
}

impl Dispatcher {
    pub fn new(ui: Arc<dyn Interaction>, stores: Arc<dyn KeyStoreProvider>) -> Self {
        Self {
            ui,
            stores,
            sticky: Mutex::new(None),
        }
    }

    /// Processes one `afirma://` URL. For `Channel::Local` returns the response to send back;
    /// for `Channel::Servlet` uploads the response and returns it as well.
    pub fn handle(
        &self,
        raw_url: &str,
        channel: Channel,
        local_version: ProtocolVersion,
    ) -> String {
        let mut version = local_version;
        let result = (|| -> Result<(Request, String), (Option<Request>, ProtocolError)> {
            let mut req = url::parse(raw_url).map_err(|e| (None, e))?;
            if channel == Channel::Servlet {
                version = req
                    .get("ver")
                    .map(ProtocolVersion::parse)
                    .unwrap_or(ProtocolVersion::V0)
                    .with_jvc(req.get("jvc").and_then(|j| j.parse().ok()).unwrap_or(1));
            }
            // Parameters stored in the intermediate server (long URLs).
            if req.get("dat").is_none()
                && req.get("fileid").is_some()
                && req.get("rtservlet").is_some()
                && req.operation != Operation::Batch
            {
                req = self.fetch_remote_request(&req).map_err(|e| (None, e))?;
            }
            if channel == Channel::Servlet && !version.is_supported() {
                return Err((
                    Some(req),
                    ProtocolError::new(errors::UNSUPPORTED_PROTOCOL_VERSION),
                ));
            }
            if let Some(mcv) = req.get("mcv") {
                if version_lt(APP_VERSION, mcv) {
                    return Err((Some(req), ProtocolError::new(errors::MINIMUM_VERSION)));
                }
            }
            let out = self
                .run(&req, version)
                .map_err(|e| (Some(req.clone()), e))?;
            let text = encode_outcome(&req, &out).map_err(|e| (Some(req.clone()), e))?;
            Ok((req, text))
        })();
        let (req, text) = match result {
            Ok((req, text)) => (Some(req), text),
            Err((req, e)) => (req, e.wire(version)),
        };
        if channel == Channel::Servlet {
            if let Some(req) = &req {
                if let (Some(id), Some(st)) = (req.get("id"), req.get("stservlet")) {
                    if let Ok(st) = servlet::validate_url(
                        st,
                        errors::INVALID_STORAGE_URL,
                        errors::LOCAL_STORAGE_URL,
                    ) {
                        if let Err(e) = servlet::store(&st, id, &text) {
                            return e.wire(version);
                        }
                    }
                }
            }
        }
        text
    }

    fn fetch_remote_request(&self, req: &Request) -> Result<Request, ProtocolError> {
        let rt = servlet::validate_url(
            req.get("rtservlet").unwrap_or(""),
            errors::INVALID_RETRIEVE_URL,
            errors::LOCAL_RETRIEVE_URL,
        )?;
        let fileid = req.get("fileid").unwrap_or("");
        let remote = servlet::retrieve(&rt, fileid)?;
        let cipher = request_cipher(req)?;
        let xml = match &cipher {
            Some(c) => c.decipher(&remote).map_err(|e| {
                ProtocolError::with_detail(errors::DECRYPTING_PARAMS, e.to_string())
            })?,
            None => return Err(ProtocolError::new(errors::DECRYPTING_PARAMS)),
        };
        let xml = b64::decode(std::str::from_utf8(&xml).unwrap_or("")).unwrap_or(xml);
        let mut inner = url::parse_xml(&xml)?;
        // Transport parameters of the launching URL are kept.
        for k in [
            "key",
            "cipher",
            "stservlet",
            "id",
            "ver",
            "jvc",
            "rtservlet",
        ] {
            if let Some(v) = req.params.get(k) {
                inner
                    .params
                    .entry(k.to_string())
                    .or_insert_with(|| v.clone());
            }
        }
        Ok(inner)
    }

    fn run(&self, req: &Request, version: ProtocolVersion) -> Result<Outcome, ProtocolError> {
        match req.operation {
            Operation::Sign | Operation::Cosign | Operation::Countersign => {
                self.sign(req, req.operation, version, false)
            }
            Operation::SignAndSave => {
                let op = match req
                    .get("cop")
                    .unwrap_or("sign")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "cosign" => Operation::Cosign,
                    "countersign" => Operation::Countersign,
                    _ => Operation::Sign,
                };
                self.sign(req, op, version, true)
            }
            Operation::SelectCert => {
                let params = extra_params(req);
                let entry = self.select(req, &params, errors::NO_CERTS_SELECTING)?;
                Ok(Outcome {
                    fields: vec![entry.certificate().der().to_vec()],
                    plain: None,
                    url_safe: true,
                })
            }
            Operation::Save => {
                let dat = req
                    .get("dat")
                    .ok_or_else(|| ProtocolError::new(errors::DATA_TO_SAVE_NOT_FOUND))?;
                let bytes = data::resolve_dat(dat, false)?;
                self.ui.save_file(&file_request(req), &bytes)?;
                Ok(Outcome {
                    fields: Vec::new(),
                    plain: Some("OK".into()),
                    url_safe: true,
                })
            }
            Operation::Load => {
                let mut fr = file_request(req);
                fr.multiple = req
                    .get("multiload")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let files = self.ui.load_files(&fr)?;
                let text = files
                    .iter()
                    .map(|(n, d)| format!("{n}:{}", b64::encode(d)))
                    .collect::<Vec<_>>()
                    .join("|");
                Ok(Outcome {
                    fields: Vec::new(),
                    plain: Some(text),
                    url_safe: false,
                })
            }
            Operation::Batch => self.batch(req),
            Operation::WebSocket | Operation::Service | Operation::GetResult => {
                Err(ProtocolError::new(errors::UNSUPPORTED_OPERATION))
            }
        }
    }

    fn sign(
        &self,
        req: &Request,
        op: Operation,
        version: ProtocolVersion,
        save: bool,
    ) -> Result<Outcome, ProtocolError> {
        let format_name = req
            .get("format")
            .ok_or_else(|| ProtocolError::new(errors::FORMAT_NOT_FOUND))?;
        let algorithm = req
            .get("algorithm")
            .ok_or_else(|| ProtocolError::new(errors::ALGORITHM_NOT_FOUND))?;
        let algo = SignatureAlgorithm::parse(algorithm)
            .map_err(|_| ProtocolError::new(errors::UNSUPPORTED_ALGORITHM))?;
        let mut params = extra_params(req);
        let triphase = format_name.to_ascii_lowercase().ends_with("tri");
        let mut input_filename = None;
        let mut data = match req.get("dat") {
            Some(d) => data::resolve_dat(
                d,
                req.get("gzip")
                    .is_some_and(|g| g.eq_ignore_ascii_case("true")),
            )?,
            None => {
                let fr = FileRequest {
                    title: Some(
                        if op == Operation::Sign {
                            "Seleccione el fichero a firmar"
                        } else {
                            "Seleccione la firma"
                        }
                        .into(),
                    ),
                    filename: params.get("filenameToLoad").map(str::to_string),
                    extensions: params
                        .get("filenameExts")
                        .map(|e| e.split(',').map(str::to_string).collect())
                        .unwrap_or_default(),
                    description: params.get("filenameDescription").map(str::to_string),
                    multiple: false,
                    current_dir: params.get("filenameCurrentDir").map(str::to_string),
                };
                let mut files = self.ui.load_files(&fr)?;
                let (name, content) = files
                    .pop()
                    .ok_or_else(|| ProtocolError::new(errors::CANCELLED))?;
                input_filename = Some(name);
                content
            }
        };
        let format = if format_name.eq_ignore_ascii_case("auto") {
            match op {
                Operation::Sign => SignFormat::auto_for_data(&data),
                _ => SignFormat::detect_signature(&data)
                    .ok_or_else(|| ProtocolError::new(errors::UNKNOWN_SIGNATURE))?,
            }
        } else {
            SignFormat::parse(format_name)
                .map_err(|_| ProtocolError::new(errors::UNSUPPORTED_FORMAT))?
        };
        // Deprecated explicit XAdES: the SHA-1 of the data is signed (`isXadesExplicitConfigurated`).
        if op == Operation::Sign
            && format == SignFormat::Xades
            && params
                .get("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("explicit"))
            && !params.get_bool_or("useManifest", false)
        {
            data = afirma_core::DigestAlgorithm::Sha1.digest(&data);
            params.set("mimeType", "hash/sha1");
        }
        let entry = self.select(req, &params, errors::NO_CERTS_SIGNING)?;
        let key = entry.key.as_ref();
        let signature = if triphase {
            let server = params
                .get_trimmed("serverUrl")
                .ok_or_else(|| {
                    ProtocolError::with_detail(
                        errors::INVALID_FORMAT_FILE,
                        "falta serverUrl para la firma trifasica",
                    )
                })?
                .to_string();
            // Name sent by each original triphase client.
            let wire = match format {
                SignFormat::Pades => "pades".to_string(),
                f => f.name().to_string(),
            };
            let cop = match op {
                Operation::Sign => afirma_batch::CryptoOp::Sign,
                Operation::Cosign => afirma_batch::CryptoOp::Cosign,
                _ => afirma_batch::CryptoOp::Countersign,
            };
            afirma_batch::client::triphase_sign(&server, &wire, cop, &data, key, algo, &params)
                .map_err(|e| ProtocolError::with_detail(errors::SIGNING_ERROR, e.to_string()))?
        } else {
            match op {
                Operation::Sign => ops::sign(format, &data, key, algo, &params),
                Operation::Cosign => ops::cosign(format, &data, None, key, algo, &params),
                _ => ops::countersign(
                    format,
                    &data,
                    CounterSignTarget::from_param(params.get("target")),
                    key,
                    algo,
                    &params,
                ),
            }
            .map_err(|e| errors::from_core(&e))?
        };
        if save {
            let mut fr = file_request(req);
            if fr.filename.is_none() {
                fr.filename = Some(format!("firma.{}", format.signed_extension()));
            }
            self.ui.save_file(&fr, &signature)?;
        }
        let mut fields = vec![entry.certificate().der().to_vec(), signature];
        if version.major >= 3 {
            if let Some(name) = input_filename {
                fields.push(
                    format!("{{\"filename\": \"{}\"}}", name.replace('"', "\\\"")).into_bytes(),
                );
            }
        }
        Ok(Outcome {
            fields,
            plain: None,
            url_safe: true,
        })
    }

    fn batch(&self, req: &Request) -> Result<Outcome, ProtocolError> {
        let dat = req
            .get("dat")
            .ok_or_else(|| ProtocolError::new(errors::DATA_NOT_FOUND))?;
        let definition = data::resolve_dat(dat, false)?;
        let json = req
            .get("jsonbatch")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            || definition.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
        if !json {
            return Err(ProtocolError::with_detail(
                errors::UNSUPPORTED_OPERATION,
                "lote XML",
            ));
        }
        if req
            .get("localBatchProcess")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return Err(ProtocolError::new(errors::INTERNAL_LOCAL_BATCH));
        }
        let pre = req
            .get("batchpresignerurl")
            .ok_or_else(|| ProtocolError::new(errors::PRESIGN_BATCH_URL_NOT_FOUND))?;
        let post = req
            .get("batchpostsignerurl")
            .ok_or_else(|| ProtocolError::new(errors::POSTSIGN_BATCH_URL_NOT_FOUND))?;
        let pre = servlet::validate_url(
            pre,
            errors::INVALID_PRESIGN_BATCH_URL,
            errors::LOCAL_PRESIGN_BATCH_URL,
        )?;
        let post = servlet::validate_url(
            post,
            errors::INVALID_POSTSIGN_BATCH_URL,
            errors::LOCAL_POSTSIGN_BATCH_URL,
        )?;
        let params = extra_params(req);
        let entry = self.select(req, &params, errors::NO_CERTS_BATCH)?;
        let result = afirma_batch::client::sign_batch(&definition, &pre, &post, entry.key.as_ref())
            .map_err(|e| {
                ProtocolError::with_detail(errors::BATCH_PRESIGN_COMMUNICATION, e.to_string())
            })?;
        let mut fields = vec![result.into_bytes()];
        if req
            .get("needcert")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            fields.push(entry.certificate().der().to_vec());
        }
        Ok(Outcome {
            fields,
            plain: None,
            url_safe: false,
        })
    }

    fn select(
        &self,
        req: &Request,
        params: &ExtraParams,
        no_certs: &'static str,
    ) -> Result<KeyEntry, ProtocolError> {
        let sticky = req
            .get("sticky")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let reset = req
            .get("resetsticky")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if sticky && !reset {
            if let Some(e) = self.sticky.lock().unwrap().clone() {
                return Ok(e);
            }
        }
        let (name, lib) = keystore_param(req);
        let store = self.stores.open(name.as_deref(), lib.as_deref())?;
        let filter = CertFilter::from_params(params);
        let entries: Vec<KeyEntry> = store
            .entries()
            .map_err(|e| errors::from_core(&e))?
            .into_iter()
            .filter(|e| filter.matches(e.certificate()))
            .collect();
        if entries.is_empty() {
            return Err(ProtocolError::new(no_certs));
        }
        let chosen = if filter.mandatory_certificate && entries.len() == 1 {
            entries[0].clone()
        } else {
            self.ui
                .select_certificate(&entries, filter.allow_external_stores)?
        };
        *self.sticky.lock().unwrap() = if sticky { Some(chosen.clone()) } else { None };
        Ok(chosen)
    }
}

fn version_lt(have: &str, need: &str) -> bool {
    let parse = |s: &str| -> Vec<u32> {
        s.split('.')
            .map(|p| p.trim().parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(have), parse(need));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x < y;
        }
    }
    false
}

fn extra_params(req: &Request) -> ExtraParams {
    req.get("properties")
        .and_then(Properties::from_base64)
        .unwrap_or_default()
}

/// `keystore` (plain) or `ksb64` (Base64): `NAME[:lib]`.
fn keystore_param(req: &Request) -> (Option<String>, Option<String>) {
    let raw = req
        .get("ksb64")
        .and_then(|v| b64::decode(v).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .or_else(|| req.get("keystore").map(str::to_string));
    match raw {
        None => (None, None),
        Some(r) => match r.split_once(':') {
            Some((n, l)) => (
                Some(n.trim().to_string()),
                Some(l.trim().to_string()).filter(|l| !l.is_empty()),
            ),
            None => (Some(r.trim().to_string()), None),
        },
    }
}

fn file_request(req: &Request) -> FileRequest {
    FileRequest {
        title: req.get("title").map(str::to_string),
        filename: req.get("filename").map(str::to_string),
        extensions: req
            .get("exts")
            .map(|e| e.split(',').map(str::to_string).collect())
            .unwrap_or_default(),
        description: req.get("desc").map(str::to_string),
        multiple: false,
        current_dir: req.get("filePath").map(str::to_string),
    }
}

fn request_cipher(req: &Request) -> Result<Option<ServerCipher>, ProtocolError> {
    ServerCipher::from_params(req.get("key"), req.get("cipher"))
        .map_err(|e| ProtocolError::with_detail(errors::UNSUPPORTED_CIPHER_KEY, e.to_string()))
}

fn encode_outcome(req: &Request, out: &Outcome) -> Result<String, ProtocolError> {
    if let Some(p) = &out.plain {
        return Ok(p.clone());
    }
    let cipher = request_cipher(req)?;
    let mut parts = Vec::new();
    for f in &out.fields {
        parts.push(match &cipher {
            Some(c) => c.cipher(f).map_err(|e| {
                ProtocolError::with_detail(errors::ENCRYPTING_SIGNATURE, e.to_string())
            })?,
            None if out.url_safe => b64::encode_url(f),
            None => b64::encode(f),
        });
    }
    Ok(parts.join("|"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_compare() {
        assert!(super::version_lt("1.9.2", "1.10"));
        assert!(!super::version_lt("1.9.2", "1.9"));
        assert!(!super::version_lt("1.9.2", "1.8.3"));
    }
}
