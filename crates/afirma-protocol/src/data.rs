//! Resolution of the `dat` parameter (`DataDownloader.downloadData`).

use crate::errors::{self, ProtocolError};
use afirma_core::b64;
use std::io::Read;

pub fn resolve_dat(dat: &str, gzip: bool) -> Result<Vec<u8>, ProtocolError> {
    let d = dat.trim();
    if gzip && b64::is_base64(d) {
        let raw = b64::decode(d)
            .map_err(|e| ProtocolError::with_detail(errors::LOADING_DATA, e.to_string()))?;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(&raw[..])
            .read_to_end(&mut out)
            .map_err(|e| ProtocolError::with_detail(errors::LOADING_DATA, e.to_string()))?;
        return Ok(out);
    }
    let lower = d.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("ftp://")
    {
        if lower.starts_with("ftp://") {
            return Err(ProtocolError::with_detail(
                errors::LOADING_DATA,
                "ftp no soportado",
            ));
        }
        return crate::servlet::get(d, None)
            .map_err(|e| ProtocolError::with_detail(errors::LOADING_DATA, e));
    }
    if lower.starts_with("file:") {
        return Err(ProtocolError::new(errors::RETRIEVE_URL_LOCAL_FILE));
    }
    if b64::is_base64(d) {
        return b64::decode(d)
            .map_err(|e| ProtocolError::with_detail(errors::LOADING_DATA, e.to_string()));
    }
    Ok(d.as_bytes().to_vec())
}
