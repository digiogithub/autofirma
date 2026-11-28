//! Protocol error codes: `AFxxxxxx` (protocol >= 4.1) and legacy `SAF_xx` messages.
//!
//! Tables are extracted from the original sources (`*ErrorCode.java`,
//! `ProtocolInvocationLauncherErrorManager.java`, `protocolmessages_es_ES.properties`).

use crate::version::ProtocolVersion;
use std::collections::HashMap;
use std::sync::OnceLock;

struct Tables {
    codes: HashMap<&'static str, (&'static str, &'static str)>,
    saf_by_key: HashMap<&'static str, &'static str>,
    saf_messages: HashMap<&'static str, String>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut codes = HashMap::new();
        for line in include_str!("../resources/error_codes.tsv").lines() {
            let mut it = line.splitn(3, '\t');
            if let (Some(k), Some(c), Some(d)) = (it.next(), it.next(), it.next()) {
                codes.insert(k, (c, d));
            }
        }
        let mut saf_by_key = HashMap::new();
        for line in include_str!("../resources/saf_association.tsv").lines() {
            if let Some((k, v)) = line.split_once('\t') {
                saf_by_key.insert(k, v);
            }
        }
        let mut saf_messages = HashMap::new();
        for line in include_str!("../resources/saf_messages.tsv").lines() {
            if let Some((k, v)) = line.split_once('\t') {
                saf_messages.insert(k, v.replace("\\n", "\n"));
            }
        }
        Tables {
            codes,
            saf_by_key,
            saf_messages,
        }
    })
}

/// An error of the original catalogue, identified by `Class.Group.NAME`
/// (e.g. `ErrorCode.Functional.CANCELLED_OPERATION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub key: &'static str,
    /// Extra detail for logs (never sent to the page).
    pub detail: Option<String>,
}

macro_rules! codes {
    ($($name:ident = $key:literal;)*) => {
        $(pub const $name: &str = $key;)*
    };
}

codes! {
    CANCELLED = "ErrorCode.Functional.CANCELLED_OPERATION";
    LOADING_DATA = "ErrorCode.Internal.LOADING_DATA_ERROR";
    UNSUPPORTED_SCHEME = "SimpleErrorCode.Request.UNSUPPORTED_REQUEST_SCHEME";
    UNSUPPORTED_OPERATION = "SimpleErrorCode.Request.UNSUPPORTED_OPERATION";
    UNSUPPORTED_PROTOCOL_VERSION = "SimpleErrorCode.Request.UNSUPPORTED_PROTOCOL_VERSION";
    MINIMUM_VERSION = "SimpleErrorCode.Functional.MINIMUM_VERSION_NON_SATISTIED";
    DATA_NOT_FOUND = "ErrorCode.Request.DATA_NOT_FOUND";
    FORMAT_NOT_FOUND = "ErrorCode.Request.SIGNATURE_FORMAT_NOT_FOUND";
    ALGORITHM_NOT_FOUND = "ErrorCode.Request.SIGNATURE_ALGORITHM_NOT_FOUND";
    UNSUPPORTED_ALGORITHM = "ErrorCode.Request.UNSUPPORTED_SIGNATURE_ALGORITHM";
    UNSUPPORTED_FORMAT = "ErrorCode.Request.UNSUPPORTED_SIGNATURE_FORMAT";
    INVALID_SESSION_ID_TO_SIGN = "ErrorCode.Request.INVALID_SESSION_ID_TO_SIGN";
    STORAGE_URL_NOT_FOUND = "ErrorCode.Request.STORAGE_URL_TO_SIGN_NOT_FOUND";
    INVALID_STORAGE_URL = "ErrorCode.Request.INVALID_STORAGE_URL_TO_SIGN";
    LOCAL_STORAGE_URL = "ErrorCode.Request.LOCAL_STORAGE_URL_TO_SIGN";
    RETRIEVE_URL_NOT_FOUND = "ErrorCode.Request.RETRIEVE_URL_TO_SIGN_NOT_FOUND";
    INVALID_RETRIEVE_URL = "ErrorCode.Request.INVALID_RETRIEVE_URL_TO_SIGN";
    LOCAL_RETRIEVE_URL = "ErrorCode.Request.LOCAL_RETRIEVE_URL";
    RETRIEVE_URL_LOCAL_FILE = "ErrorCode.Request.RETRIEVE_URL_TO_SIGN_CANT_BE_LOCAL";
    UNSUPPORTED_CIPHER_KEY = "ErrorCode.Request.UNSUPPORTED_CIPHER_KEY";
    PRESIGN_BATCH_URL_NOT_FOUND = "ErrorCode.Request.PRESIGN_BATCH_URL_NOT_FOUND";
    POSTSIGN_BATCH_URL_NOT_FOUND = "ErrorCode.Request.POSTSIGN_BATCH_URL_NOT_FOUND";
    INVALID_PRESIGN_BATCH_URL = "ErrorCode.Request.INVALID_PRESIGN_BATCH_URL";
    INVALID_POSTSIGN_BATCH_URL = "ErrorCode.Request.INVALID_POSTSIGN_BATCH_URL";
    LOCAL_PRESIGN_BATCH_URL = "ErrorCode.Request.LOCAL_PRESIGN_BATCH_URL";
    LOCAL_POSTSIGN_BATCH_URL = "ErrorCode.Request.LOCAL_POSTSIGN_BATCH_URL";
    DATA_TO_SAVE_NOT_FOUND = "ErrorCode.Request.DATA_TO_SAVE_NOT_FOUND";
    FILENAME_TO_SAVE_NOT_FOUND = "ErrorCode.Request.FILENAME_TO_SAVE_NOT_FOUND";
    KEYSTORE_ERROR = "KeyStoreErrorCode.Internal.LOADING_KEYSTORE_INTERNAL_ERROR";
    LOCKED_KEYSTORE = "ErrorCode.Functional.KEYSTORE_LOCKED";
    NO_CERTS_SIGNING = "SimpleErrorCode.Functional.NO_CERTS_FOUND_SIGNING";
    NO_CERTS_SELECTING = "SimpleErrorCode.Functional.NO_CERTS_FOUND_SELECTING_CERT";
    NO_CERTS_BATCH = "SimpleErrorCode.Functional.NO_CERTS_FOUND_SIGNING_BATCH";
    SIGNING_ERROR = "ErrorCode.Internal.UNKNOWN_SIGNING_ERROR";
    SENDING_RESULT = "SimpleErrorCode.Communication.SENDING_RESULT_OPERATION";
    ENCRYPTING_SIGNATURE = "SimpleErrorCode.Internal.ENCRIPTING_SIGNATURE";
    DECRYPTING_PARAMS = "SimpleErrorCode.Internal.DECRYPTING_PARAMS_ERROR";
    RECEIVING_SIGN_DATA = "SimpleErrorCode.Communication.RECIVING_DATA_OF_SIGN_OPERATION";
    UNKNOWN_SIGNATURE = "SimpleErrorCode.Functional.CANT_IDENTIFY_SIGNATURE_FORMAT";
    PDF_NEEDED = "PdfErrorCode.Functional.PDF_DOCUMENT_NEEDED";
    PDF_CERTIFIED = "PdfErrorCode.Internal.SIGNING_PDF_WITH_CERTIFIED_SIGN";
    PDF_PASSWORD = "PdfErrorCode.Internal.SIGNING_PDF_WITHOUT_PASSWORD";
    XML_NEEDED = "XMLErrorCode.Functional.XML_DOCUMENT_NEEDED";
    FACTURAE_NEEDED = "XAdESErrorCode.Functional.FACTURAE_NEEDED";
    FACTURAE_SIGNED = "XAdESErrorCode.Functional.FACTURAE_ALREADY_SIGNED";
    INVALID_FORMAT_FILE = "ErrorCode.Functional.INVALID_FORMAT_FILE";
    INVALID_SIGNATURE = "ErrorCode.Functional.INVALID_SIGNATURE";
    CANT_SAVE_FILE = "SimpleErrorCode.Internal.CANT_SAVE_FILE";
    CANT_LOAD_FILE = "SimpleErrorCode.Internal.CANT_LOAD_FILE";
    INVALID_SESSION_ID = "SimpleErrorCode.Request.INVALID_SESSION_ID";
    EXTERNAL_REQUEST = "SimpleErrorCode.Communication.EXTERNAL_REQUEST";
    BATCH_PRESIGN_COMMUNICATION = "BatchErrorCode.Communication.JSON_BATCH_PRESIGN_COMMUNICATION_ERROR";
    INTERNAL_JSON_BATCH = "SimpleErrorCode.Internal.INTERNAL_JSON_BATCH_ERROR";
    INTERNAL_LOCAL_BATCH = "SimpleErrorCode.Internal.INTERNAL_LOCAL_BATCH_ERROR";
}

impl ProtocolError {
    pub fn new(key: &'static str) -> Self {
        Self { key, detail: None }
    }

    pub fn with_detail(key: &'static str, detail: impl Into<String>) -> Self {
        Self {
            key,
            detail: Some(detail.into()),
        }
    }

    /// Six-digit code and description from the catalogue.
    pub fn code(&self) -> (&'static str, &'static str) {
        tables()
            .codes
            .get(self.key)
            .copied()
            .unwrap_or(("200000", "Error desconocido"))
    }

    pub fn is_cancel(&self) -> bool {
        self.key == CANCELLED
    }

    /// Text sent back to the page (`getErrorMessage`).
    pub fn wire(&self, version: ProtocolVersion) -> String {
        if version.supports(ProtocolVersion::V4_1) {
            let (code, desc) = self.code();
            let prefix = if self.is_cancel() {
                "err-11:="
            } else {
                "err-00:="
            };
            format!("{prefix}AF{code} - {desc}")
        } else {
            let t = tables();
            let saf = t.saf_by_key.get(self.key).copied().unwrap_or("SAF_53");
            if saf == "CANCEL" {
                return "CANCEL".to_string();
            }
            format!(
                "{saf}: {}",
                t.saf_messages
                    .get(saf)
                    .map(String::as_str)
                    .unwrap_or("Error desconocido")
            )
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (code, desc) = self.code();
        write!(f, "AF{code} - {desc}")?;
        if let Some(d) = &self.detail {
            write!(f, " ({d})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProtocolError {}

/// Maps a core error raised while signing to the closest protocol error.
pub fn from_core(e: &afirma_core::Error) -> ProtocolError {
    use afirma_core::Error as E;
    let key = match e {
        E::Cancelled => CANCELLED,
        E::KeystoreLocked => LOCKED_KEYSTORE,
        E::Keystore(_) => KEYSTORE_ERROR,
        E::NoCertificates => NO_CERTS_SIGNING,
        E::UnsupportedFormat(_) => UNSUPPORTED_FORMAT,
        E::UnsupportedAlgorithm(_) => UNSUPPORTED_ALGORITHM,
        E::InvalidSignature(_) => INVALID_SIGNATURE,
        E::InvalidData(m) if m.contains("no son un PDF") => PDF_NEEDED,
        E::InvalidData(m) if m.contains("factura ya") => FACTURAE_SIGNED,
        E::InvalidData(m) if m.contains("factura electronica") => FACTURAE_NEEDED,
        E::InvalidData(m) if m.contains("Enveloped") => XML_NEEDED,
        E::InvalidData(_) => INVALID_FORMAT_FILE,
        E::UnsupportedOperation(m) if m.contains("certificados") => PDF_CERTIFIED,
        E::UnsupportedOperation(m) if m.contains("contrasena") => PDF_PASSWORD,
        _ => SIGNING_ERROR,
    };
    ProtocolError::with_detail(key, e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_formats() {
        let v41 = ProtocolVersion::parse("4").with_jvc(4);
        let v3 = ProtocolVersion::parse("3");
        assert_eq!(
            ProtocolError::new(CANCELLED).wire(v41),
            "err-11:=AF500001 - Operacion cancelada por el usuario"
        );
        assert_eq!(ProtocolError::new(CANCELLED).wire(v3), "CANCEL");
        assert_eq!(
            ProtocolError::new(INVALID_SESSION_ID).wire(v41),
            "err-00:=AF620010 - El identificador de sesion del websocket es incorrecto"
        );
        assert_eq!(
            ProtocolError::new(UNSUPPORTED_FORMAT).wire(v3),
            "SAF_06: Formato de firma no soportado"
        );
        // The original maps UNKNOWN_SIGNING_ERROR twice; the later entry (SAF_03) wins.
        assert_eq!(
            ProtocolError::new(SIGNING_ERROR).wire(v3),
            "SAF_03: Error en los parámetros de entrada"
        );
    }

    #[test]
    fn all_keys_exist() {
        for k in [
            CANCELLED,
            LOADING_DATA,
            UNSUPPORTED_SCHEME,
            UNSUPPORTED_OPERATION,
            UNSUPPORTED_PROTOCOL_VERSION,
            MINIMUM_VERSION,
            DATA_NOT_FOUND,
            FORMAT_NOT_FOUND,
            ALGORITHM_NOT_FOUND,
            UNSUPPORTED_ALGORITHM,
            UNSUPPORTED_FORMAT,
            INVALID_SESSION_ID_TO_SIGN,
            STORAGE_URL_NOT_FOUND,
            INVALID_STORAGE_URL,
            LOCAL_STORAGE_URL,
            RETRIEVE_URL_NOT_FOUND,
            INVALID_RETRIEVE_URL,
            LOCAL_RETRIEVE_URL,
            RETRIEVE_URL_LOCAL_FILE,
            UNSUPPORTED_CIPHER_KEY,
            PRESIGN_BATCH_URL_NOT_FOUND,
            POSTSIGN_BATCH_URL_NOT_FOUND,
            INVALID_PRESIGN_BATCH_URL,
            INVALID_POSTSIGN_BATCH_URL,
            LOCAL_PRESIGN_BATCH_URL,
            LOCAL_POSTSIGN_BATCH_URL,
            DATA_TO_SAVE_NOT_FOUND,
            FILENAME_TO_SAVE_NOT_FOUND,
            KEYSTORE_ERROR,
            LOCKED_KEYSTORE,
            NO_CERTS_SIGNING,
            NO_CERTS_SELECTING,
            NO_CERTS_BATCH,
            SIGNING_ERROR,
            SENDING_RESULT,
            ENCRYPTING_SIGNATURE,
            DECRYPTING_PARAMS,
            RECEIVING_SIGN_DATA,
            UNKNOWN_SIGNATURE,
            PDF_NEEDED,
            PDF_CERTIFIED,
            PDF_PASSWORD,
            XML_NEEDED,
            FACTURAE_NEEDED,
            FACTURAE_SIGNED,
            INVALID_FORMAT_FILE,
            INVALID_SIGNATURE,
            CANT_SAVE_FILE,
            CANT_LOAD_FILE,
            INVALID_SESSION_ID,
            EXTERNAL_REQUEST,
            BATCH_PRESIGN_COMMUNICATION,
            INTERNAL_JSON_BATCH,
            INTERNAL_LOCAL_BATCH,
        ] {
            assert!(tables().codes.contains_key(k), "missing {k}");
        }
    }
}
