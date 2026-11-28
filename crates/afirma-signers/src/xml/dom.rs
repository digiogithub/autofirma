//! Minimal non-validating XML parser producing an arena DOM.
//!
//! It keeps what XML signatures need and generic DOM crates drop: qualified names with their
//! original prefixes, namespace declarations as attributes, and the source span of every
//! element (to insert enveloped signatures without rewriting the original text).

use afirma_core::{Error, Result};
use std::collections::HashMap;

pub const XMLNS_XML: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Clone, Debug)]
pub struct Attr {
    /// Qualified name as written (`Id`, `xmlns:ds`, `xml:lang`).
    pub name: String,
    /// Normalised value (entities resolved, whitespace normalised).
    pub value: String,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Element { name: String, attrs: Vec<Attr> },
    Text(String),
    Comment(String),
    Pi { target: String, data: String },
}

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: Kind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    /// Source span (start of start tag, end of end tag) in the decoded source.
    pub span: (usize, usize),
    /// For elements: offset in the source where the end tag starts (or the `/>` position).
    pub content_end: usize,
}

#[derive(Clone, Debug)]
pub struct Document {
    pub nodes: Vec<Node>,
    /// Top-level nodes (PIs, comments, root element) in order.
    pub top: Vec<usize>,
    pub root: usize,
    pub source: String,
    /// Declared encoding (upper case), if any.
    pub encoding: Option<String>,
    pub has_declaration: bool,
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    pos: usize,
    nodes: Vec<Node>,
    entities: HashMap<String, String>,
}

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::InvalidData(format!(
        "XML mal formado: {}",
        msg.into()
    )))
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.' | '\u{B7}')
}

impl<'a> Parser<'a> {
    fn starts(&self, p: &str) -> bool {
        self.b[self.pos..].starts_with(p.as_bytes())
    }

    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn find(&self, p: &str) -> Result<usize> {
        match self.s[self.pos..].find(p) {
            Some(i) => Ok(self.pos + i),
            None => err(format!("falta '{p}'")),
        }
    }

    fn name(&mut self) -> Result<String> {
        let start = self.pos;
        for (i, c) in self.s[self.pos..].char_indices() {
            if !is_name_char(c) {
                self.pos = start + i;
                break;
            }
            if start + i + c.len_utf8() == self.s.len() {
                self.pos = self.s.len();
            }
        }
        if self.pos == start {
            return err(format!("nombre esperado en la posicion {start}"));
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn resolve_refs(&self, raw: &str, attr: bool) -> Result<String> {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.char_indices().peekable();
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            let c = raw[i..].chars().next().unwrap();
            if c == '&' {
                let end = raw[i..].find(';').map(|e| i + e).ok_or_else(|| {
                    Error::InvalidData("XML mal formado: referencia sin ';'".into())
                })?;
                let ent = &raw[i + 1..end];
                if let Some(num) = ent.strip_prefix('#') {
                    let code = if let Some(h) = num.strip_prefix('x') {
                        u32::from_str_radix(h, 16)
                    } else {
                        num.parse::<u32>()
                    }
                    .map_err(|_| Error::InvalidData(format!("referencia invalida &{ent};")))?;
                    out.push(
                        char::from_u32(code)
                            .ok_or_else(|| Error::InvalidData("caracter invalido".into()))?,
                    );
                } else {
                    let v = match ent {
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "amp" => "&".to_string(),
                        "apos" => "'".to_string(),
                        "quot" => "\"".to_string(),
                        other => self.entities.get(other).cloned().ok_or_else(|| {
                            Error::InvalidData(format!("entidad desconocida &{other};"))
                        })?,
                    };
                    out.push_str(&v);
                }
                i = end + 1;
                continue;
            }
            if attr && matches!(c, '\t' | '\n') {
                out.push(' ');
            } else if c == '\r' {
                // Line ending normalisation: \r\n and \r become \n (space in attributes).
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                out.push(if attr { ' ' } else { '\n' });
            } else {
                out.push(c);
            }
            i += c.len_utf8();
        }
        let _ = chars.next();
        Ok(out)
    }

    fn push(&mut self, kind: Kind, parent: Option<usize>, start: usize) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            kind,
            parent,
            children: Vec::new(),
            span: (start, start),
            content_end: start,
        });
        if let Some(p) = parent {
            self.nodes[p].children.push(id);
        }
        id
    }

    fn parse_doctype(&mut self) -> Result<()> {
        // <!DOCTYPE name ... [ internal subset ]>
        self.pos += 9;
        let mut depth = 0;
        let start = self.pos;
        while self.pos < self.b.len() {
            match self.b[self.pos] {
                b'[' => depth += 1,
                b']' => depth -= 1,
                b'>' if depth == 0 => {
                    let subset = &self.s[start..self.pos];
                    self.read_entities(subset);
                    self.pos += 1;
                    return Ok(());
                }
                b'"' | b'\'' => {
                    let q = self.b[self.pos];
                    self.pos += 1;
                    while self.pos < self.b.len() && self.b[self.pos] != q {
                        self.pos += 1;
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        err("DOCTYPE sin cerrar")
    }

    fn read_entities(&mut self, subset: &str) {
        let mut rest = subset;
        while let Some(i) = rest.find("<!ENTITY") {
            rest = &rest[i + 8..];
            let decl_end = rest.find('>').unwrap_or(rest.len());
            let decl = rest[..decl_end].trim();
            if decl.starts_with('%') {
                continue;
            }
            let mut parts = decl.splitn(2, char::is_whitespace);
            let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
                continue;
            };
            let value = value.trim();
            if let Some(q) = value.chars().next().filter(|c| *c == '"' || *c == '\'') {
                if let Some(end) = value[1..].find(q) {
                    self.entities
                        .insert(name.to_string(), value[1..1 + end].to_string());
                }
            }
        }
    }

    fn parse_misc(&mut self, parent: Option<usize>) -> Result<Option<usize>> {
        let start = self.pos;
        if self.starts("<!--") {
            let end = self.find("-->")?;
            let text = self.s[self.pos + 4..end].to_string();
            self.pos = end + 3;
            let id = self.push(Kind::Comment(text), parent, start);
            self.nodes[id].span = (start, self.pos);
            return Ok(Some(id));
        }
        if self.starts("<?") {
            self.pos += 2;
            let target = self.name()?;
            let end = self.find("?>")?;
            let data = self.s[self.pos..end].trim_start().to_string();
            self.pos = end + 2;
            let id = self.push(Kind::Pi { target, data }, parent, start);
            self.nodes[id].span = (start, self.pos);
            return Ok(Some(id));
        }
        Ok(None)
    }

    fn parse_element(&mut self, parent: Option<usize>) -> Result<usize> {
        let start = self.pos;
        self.pos += 1; // '<'
        let name = self.name()?;
        let mut attrs = Vec::new();
        loop {
            self.skip_ws();
            if self.starts("/>") {
                self.pos += 2;
                let id = self.push(Kind::Element { name, attrs }, parent, start);
                self.nodes[id].span = (start, self.pos);
                self.nodes[id].content_end = self.pos - 2;
                return Ok(id);
            }
            if self.starts(">") {
                self.pos += 1;
                break;
            }
            let an = self.name()?;
            self.skip_ws();
            if !self.starts("=") {
                return err(format!("falta '=' en el atributo {an}"));
            }
            self.pos += 1;
            self.skip_ws();
            let q = *self
                .b
                .get(self.pos)
                .ok_or_else(|| Error::InvalidData("XML truncado".into()))?;
            if q != b'"' && q != b'\'' {
                return err("valor de atributo sin comillas");
            }
            self.pos += 1;
            let vstart = self.pos;
            while self.pos < self.b.len() && self.b[self.pos] != q {
                self.pos += 1;
            }
            let raw = &self.s[vstart..self.pos];
            self.pos += 1;
            let value = self.resolve_refs(raw, true)?;
            attrs.push(Attr { name: an, value });
        }
        let id = self.push(
            Kind::Element {
                name: name.clone(),
                attrs,
            },
            parent,
            start,
        );
        // Content.
        loop {
            if self.pos >= self.b.len() {
                return err(format!("elemento {name} sin cerrar"));
            }
            if self.starts("</") {
                let ce = self.pos;
                self.pos += 2;
                let close = self.name()?;
                if close != name {
                    return err(format!("se esperaba </{name}> y se encontro </{close}>"));
                }
                self.skip_ws();
                self.pos += 1; // '>'
                self.nodes[id].span = (start, self.pos);
                self.nodes[id].content_end = ce;
                return Ok(id);
            }
            if self.starts("<![CDATA[") {
                let end = self.find("]]>")?;
                let text = self.s[self.pos + 9..end]
                    .replace("\r\n", "\n")
                    .replace('\r', "\n");
                let tstart = self.pos;
                self.pos = end + 3;
                self.text(id, text, tstart);
                continue;
            }
            if self.parse_misc(Some(id))?.is_some() {
                continue;
            }
            if self.starts("<") {
                self.parse_element(Some(id))?;
                continue;
            }
            let tstart = self.pos;
            let end = self.s[self.pos..]
                .find('<')
                .map(|i| self.pos + i)
                .unwrap_or(self.s.len());
            let text = self.resolve_refs(&self.s[self.pos..end], false)?;
            self.pos = end;
            self.text(id, text, tstart);
        }
    }

    /// Appends text, merging with a previous text sibling (CDATA + text are one text node).
    fn text(&mut self, parent: usize, text: String, start: usize) {
        if let Some(&last) = self.nodes[parent].children.last() {
            if let Kind::Text(t) = &mut self.nodes[last].kind {
                t.push_str(&text);
                return;
            }
        }
        self.push(Kind::Text(text), Some(parent), start);
    }
}

/// Decodes the bytes according to the BOM / XML declaration (UTF-8, UTF-16, ISO-8859-1,
/// windows-1252 subset). Returns the text and the declared encoding.
pub fn decode(bytes: &[u8]) -> Result<(String, Option<String>)> {
    if let Some(rest) = bytes.strip_prefix(b"\xef\xbb\xbf") {
        let s = std::str::from_utf8(rest).map_err(|e| Error::InvalidData(e.to_string()))?;
        return Ok((s.to_string(), declared_encoding(s)));
    }
    if bytes.starts_with(b"\xff\xfe") || bytes.starts_with(b"\xfe\xff") {
        let le = bytes[0] == 0xff;
        let units: Vec<u16> = bytes[2..]
            .chunks(2)
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)])
                } else {
                    u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])
                }
            })
            .collect();
        let s = String::from_utf16(&units).map_err(|e| Error::InvalidData(e.to_string()))?;
        return Ok((s, Some("UTF-16".into())));
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(200)]).into_owned();
    let enc = declared_encoding(&head);
    match enc.as_deref() {
        Some("ISO-8859-1") | Some("LATIN1") | Some("ISO-8859-15") | Some("WINDOWS-1252") => {
            Ok((bytes.iter().map(|b| *b as char).collect(), enc))
        }
        _ => {
            let s = std::str::from_utf8(bytes)
                .map_err(|e| Error::InvalidData(format!("XML no es UTF-8 valido: {e}")))?;
            Ok((s.to_string(), enc))
        }
    }
}

fn declared_encoding(s: &str) -> Option<String> {
    let decl_end = s.find("?>")?;
    if !s.trim_start().starts_with("<?xml") {
        return None;
    }
    let decl = &s[..decl_end];
    let i = decl.find("encoding")?;
    let rest = decl[i + 8..].trim_start().strip_prefix('=')?.trim_start();
    let q = rest.chars().next()?;
    let end = rest[1..].find(q)?;
    Some(rest[1..1 + end].to_ascii_uppercase())
}

/// Encodes text back to the document encoding; characters that do not fit become
/// numeric character references (only valid for markup we generate).
pub fn encode(text: &str, encoding: Option<&str>) -> Vec<u8> {
    match encoding {
        Some("ISO-8859-1") | Some("LATIN1") | Some("ISO-8859-15") | Some("WINDOWS-1252") => {
            let mut out = Vec::with_capacity(text.len());
            for c in text.chars() {
                if (c as u32) < 0x100 {
                    out.push(c as u8);
                } else {
                    out.extend_from_slice(format!("&#{};", c as u32).as_bytes());
                }
            }
            out
        }
        _ => text.as_bytes().to_vec(),
    }
}

impl Document {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (source, encoding) = decode(bytes)?;
        Self::parse_str(source, encoding)
    }

    pub fn parse_str(source: String, encoding: Option<String>) -> Result<Self> {
        let mut p = Parser {
            s: &source,
            b: source.as_bytes(),
            pos: 0,
            nodes: Vec::new(),
            entities: HashMap::new(),
        };
        let mut top = Vec::new();
        let mut root = None;
        let mut has_declaration = false;
        p.skip_ws();
        if p.starts("<?xml ") || p.starts("<?xml\t") || p.starts("<?xml?") {
            let end = p.find("?>")?;
            p.pos = end + 2;
            has_declaration = true;
        }
        loop {
            p.skip_ws();
            if p.pos >= p.b.len() {
                break;
            }
            if p.starts("<!DOCTYPE") {
                p.parse_doctype()?;
                continue;
            }
            if let Some(id) = p.parse_misc(None)? {
                top.push(id);
                continue;
            }
            if p.starts("<") && root.is_none() {
                let id = p.parse_element(None)?;
                top.push(id);
                root = Some(id);
                continue;
            }
            return err(format!("contenido inesperado en la posicion {}", p.pos));
        }
        let root = root.ok_or_else(|| Error::InvalidData("XML sin elemento raiz".into()))?;
        let nodes = p.nodes;
        Ok(Self {
            nodes,
            top,
            root,
            source,
            encoding,
            has_declaration,
        })
    }

    pub fn node(&self, id: usize) -> &Node {
        &self.nodes[id]
    }

    pub fn name(&self, id: usize) -> Option<&str> {
        match &self.nodes[id].kind {
            Kind::Element { name, .. } => Some(name),
            _ => None,
        }
    }

    pub fn attrs(&self, id: usize) -> &[Attr] {
        match &self.nodes[id].kind {
            Kind::Element { attrs, .. } => attrs,
            _ => &[],
        }
    }

    pub fn attr(&self, id: usize, name: &str) -> Option<&str> {
        self.attrs(id)
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.value.as_str())
    }

    /// Resolves a prefix (`""` for the default namespace) in the scope of element `id`.
    pub fn lookup_ns(&self, id: usize, prefix: &str) -> Option<String> {
        if prefix == "xml" {
            return Some(XMLNS_XML.to_string());
        }
        let key = if prefix.is_empty() {
            "xmlns".to_string()
        } else {
            format!("xmlns:{prefix}")
        };
        let mut cur = Some(id);
        while let Some(n) = cur {
            if let Some(v) = self.attr(n, &key) {
                return Some(v.to_string());
            }
            cur = self.nodes[n].parent;
        }
        None
    }

    /// (namespace URI, local name) of an element.
    pub fn expanded_name(&self, id: usize) -> Option<(String, String)> {
        let name = self.name(id)?;
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        let ns = self.lookup_ns(id, prefix).unwrap_or_default();
        Some((ns, local.to_string()))
    }

    pub fn is_element(&self, id: usize, ns: &str, local: &str) -> bool {
        self.expanded_name(id)
            .is_some_and(|(n, l)| n == ns && l == local)
    }

    /// Element children of `id`.
    pub fn element_children(&self, id: usize) -> impl Iterator<Item = usize> + '_ {
        self.nodes[id]
            .children
            .iter()
            .copied()
            .filter(|c| matches!(self.nodes[*c].kind, Kind::Element { .. }))
    }

    /// All elements in document order (pre-order).
    pub fn descendants(&self, id: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            if matches!(self.nodes[n].kind, Kind::Element { .. }) {
                out.push(n);
                for c in self.nodes[n].children.iter().rev() {
                    stack.push(*c);
                }
            }
        }
        out
    }

    /// Element whose `Id`/`ID`/`id` attribute equals `value`.
    pub fn find_by_id(&self, value: &str) -> Option<usize> {
        self.descendants(self.root).into_iter().find(|&n| {
            ["Id", "ID", "id"]
                .iter()
                .any(|k| self.attr(n, k) == Some(value))
        })
    }

    pub fn text_content(&self, id: usize) -> String {
        let mut out = String::new();
        let mut stack = vec![id];
        while let Some(n) = stack.pop() {
            match &self.nodes[n].kind {
                Kind::Text(t) => out.push_str(t),
                Kind::Element { .. } => {
                    for c in self.nodes[n].children.iter().rev() {
                        stack.push(*c);
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Source text of an element (start tag to end tag).
    pub fn outer_source(&self, id: usize) -> &str {
        let (s, e) = self.nodes[id].span;
        &self.source[s..e]
    }

    /// Source of the document without the XML declaration.
    pub fn source_without_declaration(&self) -> &str {
        if !self.has_declaration {
            return &self.source;
        }
        let end = self.source.find("?>").map(|i| i + 2).unwrap_or(0);
        &self.source[end..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_document() {
        let d = Document::parse(
            b"<?xml version=\"1.0\"?>\n<!DOCTYPE a [<!ENTITY e \"v\">]><a xmlns:x=\"urn:x\" Id=\"r\"><x:b at='1 &amp; 2'>t&e;<![CDATA[<c>]]></x:b><!--c--><d/></a>",
        )
        .unwrap();
        assert_eq!(d.name(d.root), Some("a"));
        let b = d.element_children(d.root).next().unwrap();
        assert_eq!(
            d.expanded_name(b).unwrap(),
            ("urn:x".to_string(), "b".to_string())
        );
        assert_eq!(d.attr(b, "at"), Some("1 & 2"));
        assert_eq!(d.text_content(b), "tv<c>");
        assert_eq!(d.find_by_id("r"), Some(d.root));
        assert_eq!(
            d.outer_source(d.root).len(),
            d.source.len() - d.nodes[d.root].span.0
        );
    }
}
