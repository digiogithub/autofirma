//! Client of the intermediate server (StorageService / RetrieveService).

use crate::errors::{self, ProtocolError};
use std::time::Duration;

/// Validates a servlet URL like `UrlParameters.validateURL`: http(s), not local, no `?`/`=`.
pub fn validate_url(
    url: &str,
    invalid: &'static str,
    local: &'static str,
) -> Result<String, ProtocolError> {
    let decoded = crate::url::url_decode(url.trim());
    let u = decoded.as_str();
    let lower = u.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://"))
        || u.contains('?')
        || u.contains('=')
    {
        return Err(ProtocolError::with_detail(invalid, u.to_string()));
    }
    let host = lower
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', ':'])
        .next()
        .unwrap_or("");
    if host == "localhost" || host == "127.0.0.1" {
        return Err(ProtocolError::with_detail(local, u.to_string()));
    }
    Ok(u.to_string())
}

fn agent(timeout: Option<Duration>) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder().http_status_as_error(false);
    if let Some(t) = timeout {
        cfg = cfg.timeout_global(Some(t));
    }
    cfg.build().into()
}

/// POSTs a form body (already encoded) and returns the response text.
pub fn post_form(
    url: &str,
    body: &str,
    timeout: Option<Duration>,
) -> Result<(u16, String), String> {
    let mut resp = agent(timeout)
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body)
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .with_config()
        .limit(256 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| e.to_string())?;
    Ok((status, text))
}

pub fn get(url: &str, timeout: Option<Duration>) -> Result<Vec<u8>, String> {
    let mut resp = agent(timeout).get(url).call().map_err(|e| e.to_string())?;
    if resp.status().as_u16() >= 400 {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.body_mut()
        .with_config()
        .limit(256 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| e.to_string())
}

/// `op=put&v=1_0&id=<id>&dat=<data>` (the data is sent as is: URL-safe Base64 or cipher text).
pub fn store(stservlet: &str, id: &str, data: &str) -> Result<(), ProtocolError> {
    let body = format!("op=put&v=1_0&id={id}&dat={data}");
    match post_form(stservlet, &body, Some(Duration::from_secs(60))) {
        Ok((200, t)) if t.trim() == "OK" => Ok(()),
        Ok((_, t)) => Err(ProtocolError::with_detail(errors::SENDING_RESULT, t)),
        Err(e) => Err(ProtocolError::with_detail(errors::SENDING_RESULT, e)),
    }
}

/// `op=get&v=1_0&id=<fileid>`; a reply starting with `err-` is an error.
pub fn retrieve(rtservlet: &str, id: &str) -> Result<String, ProtocolError> {
    let body = format!("op=get&v=1_0&id={id}");
    match post_form(rtservlet, &body, Some(Duration::from_secs(60))) {
        Ok((200, t)) if !t.to_ascii_lowercase().starts_with("err-") => Ok(t.trim_end().to_string()),
        Ok((_, t)) => Err(ProtocolError::with_detail(errors::RECEIVING_SIGN_DATA, t)),
        Err(e) => Err(ProtocolError::with_detail(errors::RECEIVING_SIGN_DATA, e)),
    }
}

/// Active waiting (`aw=true`): posts `#WAIT` every 10 s until dropped.
pub struct ActiveWaiting {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ActiveWaiting {
    pub fn start(stservlet: String, id: String) -> Self {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = stop.clone();
        std::thread::spawn(move || {
            while !s.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = store(&stservlet, &id, "#WAIT");
                for _ in 0..100 {
                    if s.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        Self { stop }
    }
}

impl Drop for ActiveWaiting {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation() {
        assert!(validate_url(
            "https://sede.example.es/StorageService",
            errors::INVALID_STORAGE_URL,
            errors::LOCAL_STORAGE_URL
        )
        .is_ok());
        assert_eq!(
            validate_url(
                "http://127.0.0.1/x",
                errors::INVALID_STORAGE_URL,
                errors::LOCAL_STORAGE_URL
            )
            .unwrap_err()
            .key,
            errors::LOCAL_STORAGE_URL
        );
        assert!(validate_url(
            "ftp://x/y",
            errors::INVALID_STORAGE_URL,
            errors::LOCAL_STORAGE_URL
        )
        .is_err());
        assert!(validate_url(
            "https://x/y?a=b",
            errors::INVALID_STORAGE_URL,
            errors::LOCAL_STORAGE_URL
        )
        .is_err());
    }
}
