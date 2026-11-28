//! Minimal content detection used for CAdES contentHints and `auto` format selection.
//!
//! The original uses jmimemagic; descriptions here are the ones it produces for the common
//! types. Unknown data falls back to `application/octet-stream` / `binary`, like the original.

use std::sync::OnceLock;

pub const DEFAULT_MIMETYPE: &str = "application/octet-stream";
pub const DEFAULT_CONTENT_DESCRIPTION: &str = "binary";
pub const DEFAULT_CONTENT_OID_DATA: &str = "1.2.840.113549.1.7.1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MimeInfo {
    pub mime_type: &'static str,
    pub description: &'static str,
    pub extension: &'static str,
}

pub fn detect(data: &[u8]) -> MimeInfo {
    let m = |mime_type, description, extension| MimeInfo {
        mime_type,
        description,
        extension,
    };
    if data.starts_with(b"%PDF-") {
        return m("application/pdf", "PDF document", "pdf");
    }
    if data.starts_with(b"\x89PNG") {
        return m("image/png", "PNG image data,", "png");
    }
    if data.starts_with(&[0xff, 0xd8]) {
        return m("image/jpeg", "JPEG image data", "jpg");
    }
    if data.starts_with(b"GIF8") {
        return m("image/gif", "GIF image data", "gif");
    }
    if data.starts_with(b"PK\x03\x04") {
        return m("application/zip", "Zip archive data", "zip");
    }
    if is_xml(data) {
        return m("text/xml", "XML 1.0 Document", "xml");
    }
    if is_text(data) {
        return m("text/plain", "Texto plano", "txt");
    }
    m(DEFAULT_MIMETYPE, DEFAULT_CONTENT_DESCRIPTION, "bin")
}

pub fn is_xml(data: &[u8]) -> bool {
    let text = skip_bom(data);
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    let text = &text[start..];
    text.starts_with(b"<?xml") || (text.starts_with(b"<") && roxml_like_ok(text))
}

fn roxml_like_ok(text: &[u8]) -> bool {
    // Cheap check: begins with an element and ends with '>'.
    let end = text.iter().rposition(|b| !b.is_ascii_whitespace());
    matches!(end, Some(i) if text[i] == b'>')
        && text.get(1).is_some_and(|c| c.is_ascii_alphabetic())
}

fn skip_bom(data: &[u8]) -> &[u8] {
    data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)
}

fn is_text(data: &[u8]) -> bool {
    !data.is_empty()
        && std::str::from_utf8(data).is_ok()
        && data.iter().all(|b| *b >= 0x20 || b"\t\n\r\x0c".contains(b))
}

fn oid_table() -> &'static Vec<(String, String)> {
    static TABLE: OnceLock<Vec<(String, String)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        crate::properties::Properties::parse(include_str!("../resources/mimetypes_oids.properties"))
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    })
}

/// MIME type to content OID (`MimeHelper.transformMimeTypeToOid`).
pub fn mime_to_oid(mime: &str) -> String {
    oid_table()
        .iter()
        .find(|(_, m)| m == mime)
        .map(|(o, _)| o.clone())
        .unwrap_or_else(|| DEFAULT_CONTENT_OID_DATA.to_string())
}

/// Content OID to MIME type (`MimeHelper.transformOidToMimeType`).
pub fn oid_to_mime(oid: &str) -> String {
    oid_table()
        .iter()
        .find(|(o, _)| o == oid)
        .map(|(_, m)| m.clone())
        .unwrap_or_else(|| DEFAULT_MIMETYPE.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_types() {
        assert_eq!(detect(b"hola\n").description, "Texto plano");
        assert_eq!(detect(b"%PDF-1.7\n").mime_type, "application/pdf");
        assert_eq!(detect(b"<?xml version=\"1.0\"?><a/>").mime_type, "text/xml");
        assert_eq!(detect(&[0u8, 1, 2]).description, "binary");
        assert_eq!(mime_to_oid("application/pdf"), "1.2.840.10003.5.109.1");
        assert_eq!(mime_to_oid("text/plain"), DEFAULT_CONTENT_OID_DATA);
    }
}
