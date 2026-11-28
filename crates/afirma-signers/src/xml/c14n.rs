//! Canonical XML 1.0 (inclusive, without comments) and Exclusive XML Canonicalization 1.0.

use super::dom::{Document, Kind, XMLNS_XML};
use std::collections::BTreeMap;

pub const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub const C14N_WITH_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const EXC_C14N_WITH_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Inclusive,
    Exclusive,
}

#[derive(Clone, Copy)]
pub struct Options<'a> {
    pub method: Method,
    pub with_comments: bool,
    /// Elements (with their subtrees) removed from the node set.
    pub exclude: &'a dyn Fn(&Document, usize) -> bool,
}

impl Method {
    /// Parses a canonicalization URI; returns (method, with_comments).
    pub fn from_uri(uri: &str) -> Option<(Self, bool)> {
        match uri {
            C14N => Some((Self::Inclusive, false)),
            C14N_WITH_COMMENTS => Some((Self::Inclusive, true)),
            EXC_C14N => Some((Self::Exclusive, false)),
            EXC_C14N_WITH_COMMENTS => Some((Self::Exclusive, true)),
            _ => None,
        }
    }
}

fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// In-scope namespace declarations of an element: prefix -> URI (default ns under "").
fn in_scope(doc: &Document, id: usize) -> BTreeMap<String, String> {
    let mut chain = Vec::new();
    let mut cur = Some(id);
    while let Some(n) = cur {
        chain.push(n);
        cur = doc.node(n).parent;
    }
    let mut map = BTreeMap::new();
    for n in chain.into_iter().rev() {
        for a in doc.attrs(n) {
            if a.name == "xmlns" {
                map.insert(String::new(), a.value.clone());
            } else if let Some(p) = a.name.strip_prefix("xmlns:") {
                map.insert(p.to_string(), a.value.clone());
            }
        }
    }
    map.retain(|k, v| !(k.is_empty() && v.is_empty()));
    map
}

fn prefix_of(qname: &str) -> &str {
    qname.split_once(':').map_or("", |(p, _)| p)
}

/// Canonicalizes the subtree rooted at element `apex` (a document subset whose ancestors are
/// not in the node set).
pub fn canonicalize_element(doc: &Document, apex: usize, opts: Options<'_>) -> String {
    let mut out = String::new();
    let rendered: BTreeMap<String, String> = BTreeMap::new();
    render(doc, apex, true, &rendered, opts, &mut out);
    out
}

/// Canonicalizes the whole document (same-document reference `URI=""`).
pub fn canonicalize_document(doc: &Document, opts: Options<'_>) -> String {
    let mut out = String::new();
    let rendered = BTreeMap::new();
    let mut after_root = false;
    for &t in &doc.top {
        match &doc.node(t).kind {
            Kind::Element { .. } => {
                render(doc, t, false, &rendered, opts, &mut out);
                after_root = true;
            }
            Kind::Pi { target, data } => {
                if after_root {
                    out.push('\n');
                }
                out.push_str("<?");
                out.push_str(target);
                if !data.is_empty() {
                    out.push(' ');
                    out.push_str(data);
                }
                out.push_str("?>");
                if !after_root {
                    out.push('\n');
                }
            }
            Kind::Comment(c) if opts.with_comments => {
                if after_root {
                    out.push('\n');
                }
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
                if !after_root {
                    out.push('\n');
                }
            }
            _ => {}
        }
    }
    out
}

fn render(
    doc: &Document,
    id: usize,
    is_apex: bool,
    parent_rendered: &BTreeMap<String, String>,
    opts: Options<'_>,
    out: &mut String,
) {
    if (opts.exclude)(doc, id) {
        return;
    }
    let Kind::Element { name, attrs } = &doc.node(id).kind else {
        return;
    };
    let scope = in_scope(doc, id);
    let mut rendered = parent_rendered.clone();
    let mut ns_out: Vec<(String, String)> = Vec::new();

    let visibly_used = |p: &str| -> bool {
        prefix_of(name) == p
            || attrs.iter().any(|a| {
                !a.name.starts_with("xmlns") && a.name.contains(':') && prefix_of(&a.name) == p
            })
    };

    match opts.method {
        Method::Inclusive => {
            for (p, uri) in &scope {
                if p == "xml" {
                    continue;
                }
                if parent_rendered.get(p) != Some(uri) {
                    ns_out.push((p.clone(), uri.clone()));
                    rendered.insert(p.clone(), uri.clone());
                }
            }
        }
        Method::Exclusive => {
            for (p, uri) in &scope {
                if p == "xml" || !visibly_used(p) {
                    continue;
                }
                if parent_rendered.get(p) != Some(uri) {
                    ns_out.push((p.clone(), uri.clone()));
                    rendered.insert(p.clone(), uri.clone());
                }
            }
        }
    }
    // xmlns="" when the element is in no namespace but an output ancestor declared a default.
    if !scope.contains_key("")
        && parent_rendered.get("").is_some_and(|v| !v.is_empty())
        && (opts.method == Method::Inclusive || prefix_of(name).is_empty())
    {
        ns_out.push((String::new(), String::new()));
        rendered.insert(String::new(), String::new());
    }
    ns_out.sort();

    // Attributes: own (non namespace) + inherited xml:* on the apex (inclusive only).
    let mut attr_out: Vec<(String, String, String, String)> = Vec::new(); // (ns uri, local, qname, value)
    for a in attrs {
        if a.name == "xmlns" || a.name.starts_with("xmlns:") {
            continue;
        }
        let (ns, local) = match a.name.split_once(':') {
            Some((p, l)) => (
                if p == "xml" {
                    XMLNS_XML.to_string()
                } else {
                    scope.get(p).cloned().unwrap_or_default()
                },
                l.to_string(),
            ),
            None => (String::new(), a.name.clone()),
        };
        attr_out.push((ns, local, a.name.clone(), a.value.clone()));
    }
    if is_apex && opts.method == Method::Inclusive {
        let mut cur = doc.node(id).parent;
        while let Some(p) = cur {
            for a in doc.attrs(p) {
                if let Some(local) = a.name.strip_prefix("xml:") {
                    if !attr_out.iter().any(|x| x.2 == a.name) {
                        attr_out.push((
                            XMLNS_XML.to_string(),
                            local.to_string(),
                            a.name.clone(),
                            a.value.clone(),
                        ));
                    }
                }
            }
            cur = doc.node(p).parent;
        }
    }
    attr_out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    out.push('<');
    out.push_str(name);
    for (p, uri) in &ns_out {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(uri, out);
        out.push('"');
    }
    for (_, _, q, v) in &attr_out {
        out.push(' ');
        out.push_str(q);
        out.push_str("=\"");
        escape_attr(v, out);
        out.push('"');
    }
    out.push('>');
    for &c in &doc.node(id).children {
        match &doc.node(c).kind {
            Kind::Element { .. } => render(doc, c, false, &rendered, opts, out),
            Kind::Text(t) => escape_text(t, out),
            Kind::Pi { target, data } => {
                out.push_str("<?");
                out.push_str(target);
                if !data.is_empty() {
                    out.push(' ');
                    out.push_str(data);
                }
                out.push_str("?>");
            }
            Kind::Comment(t) if opts.with_comments => {
                out.push_str("<!--");
                out.push_str(t);
                out.push_str("-->");
            }
            Kind::Comment(_) => {}
        }
    }
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

pub fn no_exclusion(_: &Document, _: usize) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inc() -> Options<'static> {
        Options {
            method: Method::Inclusive,
            with_comments: false,
            exclude: &no_exclusion,
        }
    }

    #[test]
    fn w3c_style_cases() {
        let d = Document::parse(
            b"<?xml version=\"1.0\"?>\n<!--c--><doc xmlns=\"urn:a\" xmlns:b=\"urn:b\" xml:lang=\"es\"><e2 b:y=\"1\" a=\"&#9;x\"   ><b:x/></e2><e3 xmlns=\"\"/></doc>",
        )
        .unwrap();
        assert_eq!(
            canonicalize_document(&d, inc()),
            "<doc xmlns=\"urn:a\" xmlns:b=\"urn:b\" xml:lang=\"es\"><e2 a=\"&#x9;x\" b:y=\"1\"><b:x></b:x></e2><e3 xmlns=\"\"></e3></doc>"
        );
        let e2 = d.element_children(d.root).next().unwrap();
        assert_eq!(
            canonicalize_element(&d, e2, inc()),
            "<e2 xmlns=\"urn:a\" xmlns:b=\"urn:b\" a=\"&#x9;x\" xml:lang=\"es\" b:y=\"1\"><b:x></b:x></e2>"
        );
        let exc = Options {
            method: Method::Exclusive,
            with_comments: false,
            exclude: &no_exclusion,
        };
        assert_eq!(
            canonicalize_element(&d, e2, exc),
            "<e2 xmlns=\"urn:a\" xmlns:b=\"urn:b\" a=\"&#x9;x\" b:y=\"1\"><b:x></b:x></e2>"
        );
    }
}

#[cfg(test)]
mod xmllint_tests {
    use super::*;

    /// Cross-checks whole-document canonicalization with libxml2 when `xmllint` exists.
    #[test]
    fn matches_xmllint_on_samples() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/golden");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("xsig") {
                continue;
            }
            let Ok(out) = std::process::Command::new("xmllint")
                .arg("--c14n")
                .arg(&p)
                .output()
            else {
                return;
            };
            let bytes = std::fs::read(&p).unwrap();
            let doc = Document::parse(&bytes).unwrap();
            let ours = canonicalize_document(
                &doc,
                Options {
                    method: Method::Inclusive,
                    with_comments: false,
                    exclude: &no_exclusion,
                },
            );
            assert_eq!(ours.as_bytes(), &out.stdout[..], "{}", p.display());
        }
    }
}
