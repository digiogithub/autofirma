//! Request body parsing with the quirks of each original servlet.

use std::collections::HashMap;

pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits on `&` and the first `=`; later duplicates win. `decode` URL-decodes the values.
pub fn parse(body: &str, decode: bool) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for part in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        m.insert(
            k.to_string(),
            if decode { url_decode(v) } else { v.to_string() },
        );
    }
    m
}

/// Batch servlets: GET uses (decoded) query parameters, other methods the raw body. A body
/// piece without `=` is an error ("La peticion no esta bien formada").
pub fn batch_params(
    method: &axum::http::Method,
    query: Option<&str>,
    body: &str,
) -> Result<HashMap<String, String>, String> {
    if method == axum::http::Method::GET {
        return Ok(parse(query.unwrap_or(""), true));
    }
    let mut m = HashMap::new();
    for part in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| "La peticion no esta bien formada".to_string())?;
        m.insert(k.to_string(), v.to_string());
    }
    Ok(m)
}
