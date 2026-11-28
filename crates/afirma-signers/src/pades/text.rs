//! PDF string encoding and the layer-2 text template of the visible signature.

use afirma_core::{oids, Certificate};

/// Encodes a PDF text string: literal when printable ASCII, else UTF-16BE hex with BOM.
pub fn pdf_text_string(s: &str) -> String {
    if s.chars().all(|c| (' '..='~').contains(&c)) {
        let mut out = String::from("(");
        for c in s.chars() {
            if matches!(c, '(' | ')' | '\\') {
                out.push('\\');
            }
            out.push(c);
        }
        out.push(')');
        out
    } else {
        let mut out = String::from("<FEFF");
        for u in s.encode_utf16() {
            out.push_str(&format!("{u:04X}"));
        }
        out.push('>');
        out
    }
}

/// Encodes text for a content stream shown with a WinAnsi Type1 font.
pub fn winansi_literal(s: &str) -> String {
    let mut out = String::from("(");
    for c in s.chars() {
        let b: u32 = match c as u32 {
            0x20..=0x7e | 0xa0..=0xff => c as u32,
            0x20ac => 0x80,
            0x2019 => 0x92,
            0x201c => 0x93,
            0x201d => 0x94,
            0x2013 => 0x96,
            0x2014 => 0x97,
            _ => '?' as u32,
        };
        match b {
            0x28 | 0x29 | 0x5c => {
                out.push('\\');
                out.push(b as u8 as char);
            }
            0x20..=0x7e => out.push(b as u8 as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out.push(')');
    out
}

/// Values available to the layer-2 template.
pub struct TemplateValues<'a> {
    pub cert: &'a Certificate,
    pub time: time::OffsetDateTime,
    pub reason: Option<&'a str>,
    pub location: Option<&'a str>,
    pub contact: Option<&'a str>,
}

/// Replaces `$$SUBJECTCN$$`, `$$SIGNDATE=pattern$$`, ... like `PdfVisibleAreasUtils`.
pub fn expand_template(template: &str, v: &TemplateValues<'_>) -> String {
    let cert = v.cert;
    let mut out = template
        .replace("$$SUBJECTCN$$", &cert.subject_cn().unwrap_or_default())
        .replace("$$SUBJECTDN$$", &cert.subject_dn())
        .replace("$$ISSUERCN$$", &cert.issuer_cn().unwrap_or_default())
        .replace("$$CERTSERIAL$$", &cert.serial_hex())
        .replace(
            "$$GIVENNAME$$",
            &cert.subject_attr(oids::AT_GIVEN_NAME).unwrap_or_default(),
        )
        .replace(
            "$$SURNAME$$",
            &cert.subject_attr(oids::AT_SURNAME).unwrap_or_default(),
        )
        .replace(
            "$$ORGANIZATION$$",
            &cert.subject_attr(oids::AT_ORGANIZATION).unwrap_or_default(),
        )
        .replace("$$REASON$$", v.reason.unwrap_or(""))
        .replace("$$LOCATION$$", v.location.unwrap_or(""))
        .replace("$$CONTACT$$", v.contact.unwrap_or(""));
    while let Some(start) = out.find("$$SIGNDATE=") {
        let rest = &out[start + 11..];
        let Some(end) = rest.find("$$") else { break };
        let pattern = rest[..end].to_string();
        let formatted = java_date_format(&pattern, v.time);
        out.replace_range(start..start + 11 + end + 2, &formatted);
    }
    out
}

/// Subset of `java.text.SimpleDateFormat` (UTC).
pub fn java_date_format(pattern: &str, t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            i += 1;
            while i < chars.len() && chars[i] != '\'' {
                out.push(chars[i]);
                i += 1;
            }
            i += 1;
            continue;
        }
        let mut n = 1;
        while i + n < chars.len() && chars[i + n] == c {
            n += 1;
        }
        let pad = |v: i64, w: usize| format!("{v:0w$}");
        match c {
            'y' if n == 2 => out.push_str(&pad(i64::from(t.year() % 100), 2)),
            'y' => out.push_str(&pad(i64::from(t.year()), n.max(4))),
            'M' => out.push_str(&pad(i64::from(u8::from(t.month())), n)),
            'd' => out.push_str(&pad(i64::from(t.day()), n)),
            'H' => out.push_str(&pad(i64::from(t.hour()), n)),
            'h' => out.push_str(&pad(i64::from((t.hour() + 11) % 12 + 1), n)),
            'm' => out.push_str(&pad(i64::from(t.minute()), n)),
            's' => out.push_str(&pad(i64::from(t.second()), n)),
            'S' => out.push_str(&pad(i64::from(t.millisecond()), n)),
            'a' => out.push_str(if t.hour() < 12 { "AM" } else { "PM" }),
            'z' => out.push_str("UTC"),
            'Z' => out.push_str("+0000"),
            'X' => out.push('Z'),
            c if c.is_ascii_alphabetic() => {}
            c => {
                for _ in 0..n {
                    out.push(c);
                }
            }
        }
        i += n;
    }
    out
}

/// PDF date `D:YYYYMMDDHHmmSS+00'00'`.
pub fn pdf_date(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}+00'00'",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_patterns() {
        let t = time::macros::datetime!(2026-11-28 17:04:05 UTC);
        assert_eq!(
            java_date_format("dd/MM/yyyy HH:mm:ss z", t),
            "28/11/2026 17:04:05 UTC"
        );
        assert_eq!(java_date_format("yyyy-MM-dd'T'HH", t), "2026-11-28T17");
        assert_eq!(pdf_date(t), "D:20261128170405+00'00'");
    }

    #[test]
    fn strings() {
        assert_eq!(pdf_text_string("a(b)"), "(a\\(b\\))");
        assert_eq!(pdf_text_string("ñ"), "<FEFF00F1>");
        assert_eq!(winansi_literal("día"), "(d\\355a)");
    }
}
