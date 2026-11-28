//! `afirma://` URL parsing (`ProtocolInvocationUriParser`), including the XML form
//! `<op><e k="key" v="value"/></op>` retrieved from the intermediate server.

use crate::errors::{self, ProtocolError};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    WebSocket,
    Service,
    Batch,
    SelectCert,
    Save,
    SignAndSave,
    Sign,
    Cosign,
    Countersign,
    Load,
    GetResult,
}

impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::WebSocket => "websocket",
            Self::Service => "service",
            Self::Batch => "batch",
            Self::SelectCert => "selectcert",
            Self::Save => "save",
            Self::SignAndSave => "signandsave",
            Self::Sign => "sign",
            Self::Cosign => "cosign",
            Self::Countersign => "countersign",
            Self::Load => "load",
            Self::GetResult => "getresult",
        }
    }

    fn from_name(n: &str) -> Option<Self> {
        Some(match n.to_ascii_lowercase().as_str() {
            "websocket" => Self::WebSocket,
            "service" => Self::Service,
            "batch" => Self::Batch,
            "selectcert" => Self::SelectCert,
            "save" => Self::Save,
            "signandsave" => Self::SignAndSave,
            "sign" | "op" => Self::Sign,
            "cosign" => Self::Cosign,
            "countersign" => Self::Countersign,
            "load" => Self::Load,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub operation: Operation,
    pub params: HashMap<String, String>,
}

impl Request {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.params
            .get(k)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
}

/// Percent-decoding like `URLDecoder.decode(s, "UTF-8")` (`+` becomes a space).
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

/// Splits a query string on `&` and the first `=`, URL-decoding the values.
pub fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        m.insert(k.to_string(), url_decode(v));
    }
    m
}

pub fn parse(url: &str) -> Result<Request, ProtocolError> {
    let url = url.trim();
    if url.starts_with("getresult?") || url == "getresult" {
        let q = url.split_once('?').map_or("", |(_, q)| q);
        return Ok(Request {
            operation: Operation::GetResult,
            params: parse_query(q),
        });
    }
    let rest = url
        .strip_prefix("afirma://")
        .ok_or_else(|| ProtocolError::new(errors::UNSUPPORTED_SCHEME))?;
    let (host, query) = rest.split_once('?').unwrap_or((rest, ""));
    let host = host.trim_end_matches('/');
    let operation = Operation::from_name(host)
        .ok_or_else(|| ProtocolError::new(errors::UNSUPPORTED_OPERATION))?;
    Ok(Request {
        operation,
        params: parse_query(query),
    })
}

/// Parses the XML form of the parameters (values are URL-encoded).
pub fn parse_xml(xml: &[u8]) -> Result<Request, ProtocolError> {
    let doc = afirma_signers::xml::Document::parse(xml)
        .map_err(|e| ProtocolError::with_detail(errors::RECEIVING_SIGN_DATA, e.to_string()))?;
    let name = doc.name(doc.root).unwrap_or_default().to_string();
    let operation = Operation::from_name(&name)
        .ok_or_else(|| ProtocolError::new(errors::UNSUPPORTED_OPERATION))?;
    let mut params = HashMap::new();
    for e in doc.element_children(doc.root) {
        if let (Some(k), Some(v)) = (doc.attr(e, "k"), doc.attr(e, "v")) {
            params.insert(k.to_string(), url_decode(v));
        }
    }
    Ok(Request { operation, params })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        let r = parse("afirma://sign?op=sign&format=CAdES&algorithm=SHA512withRSA&dat=aGV5-_&properties=a%3Db").unwrap();
        assert_eq!(r.operation, Operation::Sign);
        assert_eq!(r.get("dat"), Some("aGV5-_"));
        assert_eq!(r.get("properties"), Some("a=b"));
        assert_eq!(
            parse("afirma://websocket/?ports=1,2&v=4")
                .unwrap()
                .operation,
            Operation::WebSocket
        );
        assert_eq!(
            parse("afirma://signandsave?x=1").unwrap().operation,
            Operation::SignAndSave
        );
        assert_eq!(
            parse("getresult?idsession=abc").unwrap().get("idsession"),
            Some("abc")
        );
        assert!(parse("http://x").is_err());
        assert!(parse("afirma://unknown?x").is_err());
        assert_eq!(url_decode("a+b%41%zz"), "a bA%zz");
    }

    #[test]
    fn parses_xml_form() {
        let r = parse_xml(b"<sign><e k=\"format\" v=\"CAdES\"/><e k=\"dat\" v=\"a%2Bb\"/></sign>")
            .unwrap();
        assert_eq!(r.operation, Operation::Sign);
        assert_eq!(r.get("dat"), Some("a+b"));
    }
}
