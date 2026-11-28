//! Java `.properties` parsing and serialisation.
//!
//! AutoFirma transports `extraParams` as Base64 of a Java properties text, both in the
//! `afirma://` protocol and in the triphase server. Both directions must accept what
//! `java.util.Properties.load` accepts and produce what `Properties.store` produces.

use std::collections::BTreeMap;

/// Ordered key/value map with Java properties semantics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Properties {
    map: BTreeMap<String, String>,
}

impl Properties {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses text following `java.util.Properties.load(Reader)` rules.
    pub fn parse(text: &str) -> Self {
        let mut props = Properties::new();
        let mut logical = String::new();
        let mut continuing = false;
        for raw in text.split(['\n', '\r']) {
            let line = if continuing { raw.trim_start() } else { raw };
            if !continuing {
                let t = line.trim_start();
                if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
                    continue;
                }
                logical.clear();
                logical.push_str(t);
            } else {
                logical.push_str(line);
            }
            // A line ends in a continuation when it has an odd number of trailing backslashes.
            let trailing = logical.chars().rev().take_while(|c| *c == '\\').count();
            if trailing % 2 == 1 {
                logical.pop();
                continuing = true;
                continue;
            }
            continuing = false;
            let (k, v) = split_key_value(&logical);
            props.map.insert(unescape(&k), unescape(&v));
        }
        if continuing && !logical.is_empty() {
            let (k, v) = split_key_value(&logical);
            props.map.insert(unescape(&k), unescape(&v));
        }
        props
    }

    /// Parses Base64 (either alphabet) of a properties text. Invalid input yields `None`.
    pub fn from_base64(text: &str) -> Option<Self> {
        let bytes = crate::b64::decode(text).ok()?;
        Some(Self::parse(&String::from_utf8_lossy(&bytes)))
    }

    /// Serialises like `Properties.store` (without the date comment line).
    pub fn store(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.map {
            out.push_str(&escape(k, true));
            out.push('=');
            out.push_str(&escape(v, false));
            out.push('\n');
        }
        out
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(String::as_str)
    }

    /// Value of `key` with surrounding whitespace removed; empty values count as absent.
    pub fn get_trimmed(&self, key: &str) -> Option<&str> {
        self.get(key).map(str::trim).filter(|v| !v.is_empty())
    }

    /// Java `Boolean.parseBoolean` semantics: only a case-insensitive `true` is true.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).map(|v| v.trim().eq_ignore_ascii_case("true"))
    }

    pub fn get_bool_or(&self, key: &str, default: bool) -> bool {
        self.get_bool(key).unwrap_or(default)
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.map.insert(key.into(), value.into());
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.map.remove(key)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.map.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Properties {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        let mut p = Properties::new();
        for (k, v) in iter {
            p.set(k, v);
        }
        p
    }
}

fn split_key_value(line: &str) -> (String, String) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut key = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            key.push(c);
            key.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '=' || c == ':' || c.is_whitespace() {
            break;
        }
        key.push(c);
        i += 1;
    }
    // Skip whitespace, then at most one separator, then whitespace.
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    if i < chars.len() && (chars[i] == '=' || chars[i] == ':') {
        i += 1;
    }
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    (key, chars[i..].iter().collect())
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('f') => out.push('\u{c}'),
            Some('u') => {
                let hex: String = (0..4).filter_map(|_| it.next()).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => out.push_str(&hex),
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

fn escape(s: &str, is_key: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        match c {
            ' ' if is_key || i == 0 => out.push_str("\\ "),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{c}' => out.push_str("\\f"),
            '=' | ':' | '#' | '!' => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_java_syntax() {
        let p = Properties::parse(
            "# comment\n! other\nmode=implicit\nformat : XAdES Detached\nkey value\n\
             multi=a\\\n    b\nuni=\\u00e1\nesc=a\\=b\\nc\n",
        );
        assert_eq!(p.get("mode"), Some("implicit"));
        assert_eq!(p.get("format"), Some("XAdES Detached"));
        assert_eq!(p.get("key"), Some("value"));
        assert_eq!(p.get("multi"), Some("ab"));
        assert_eq!(p.get("uni"), Some("á"));
        assert_eq!(p.get("esc"), Some("a=b\nc"));
    }

    #[test]
    fn store_roundtrip() {
        let mut p = Properties::new();
        p.set("layer2Text", "Firmado por $$SUBJECTCN$$\nel día");
        p.set("filters", "subject.contains:TEST;nonexpired:");
        let back = Properties::parse(&p.store());
        assert_eq!(back, p);
    }

    #[test]
    fn booleans_follow_java() {
        let p = Properties::parse("a=TRUE\nb=yes\nc= true ");
        assert_eq!(p.get_bool("a"), Some(true));
        assert_eq!(p.get_bool("b"), Some(false));
        assert_eq!(p.get_bool("c"), Some(true));
        assert_eq!(p.get_bool("d"), None);
    }
}
