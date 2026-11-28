//! Certificate filters (`CertFilterManager`): `filter`, `filters`, `filters.1`, ... extraParams.
//!
//! Several values (enumerated form) are OR-ed; criteria inside one value are separated by `;`
//! and AND-ed. Without any filter, expired certificates are hidden.

use crate::cert::Certificate;
use crate::{oids, DigestAlgorithm, Properties};
use std::time::SystemTime;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Criterion {
    DisableExternalStores,
    Dnie,
    SigningCert,
    AuthCert,
    KeyUsage([Option<bool>; 9]),
    NonExpired(bool),
    SubjectContains(String),
    IssuerContains(String),
    SubjectRfc2254(String),
    IssuerRfc2254(String),
    Thumbprint(DigestAlgorithm, Vec<u8>),
    PolicyId(Vec<String>),
    Pseudonym(PseudonymMode),
    EncodedCert(Vec<u8>),
    /// Recognised but not evaluable here (`ssl:`, `qualified:`, `sscd:`): passes.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PseudonymMode {
    Only,
    AndOthers,
}

const KEY_USAGES: [&str; 9] = [
    "digitalsignature",
    "nonrepudiation",
    "keyencipherment",
    "dataencipherment",
    "keyagreement",
    "keycertsign",
    "crlsign",
    "encipheronly",
    "decipheronly",
];

#[derive(Clone, Debug, Default)]
pub struct CertFilter {
    /// OR of AND-groups.
    alternatives: Vec<Vec<Criterion>>,
    pub allow_external_stores: bool,
    /// `headless=true` or `mandatoryCertSelection=false`: a single match is auto-selected.
    pub mandatory_certificate: bool,
}

fn parse_bool_triple(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_value(value: &str) -> (Vec<Criterion>, bool) {
    let mut crit = Vec::new();
    let mut ku: [Option<bool>; 9] = [None; 9];
    let mut has_ku = false;
    let mut allow_external = true;
    let mut parts: Vec<&str> = value
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    parts.sort_unstable();
    for p in parts {
        let lower = p.to_ascii_lowercase();
        let after = |prefix: &str| p[prefix.len()..].to_string();
        if lower == "disableopeningexternalstores" {
            allow_external = false;
            crit.push(Criterion::DisableExternalStores);
        } else if lower.starts_with("dnie:") {
            crit.push(Criterion::Dnie);
        } else if lower.starts_with("signingcert:") {
            crit.push(Criterion::SigningCert);
        } else if lower.starts_with("authcert:") {
            crit.push(Criterion::AuthCert);
        } else if let Some(rest) = lower.strip_prefix("keyusage.") {
            if let Some((name, v)) = rest.split_once(':') {
                if let Some(i) = KEY_USAGES.iter().position(|k| *k == name) {
                    ku[i] = parse_bool_triple(v);
                    has_ku = true;
                }
            }
        } else if lower.starts_with("nonexpired:") {
            let v = after("nonexpired:");
            crit.push(Criterion::NonExpired(
                v.trim().is_empty() || parse_bool_triple(&v).unwrap_or(true),
            ));
        } else if lower.starts_with("subject.contains:") {
            crit.push(Criterion::SubjectContains(after("subject.contains:")));
        } else if lower.starts_with("issuer.contains:") {
            crit.push(Criterion::IssuerContains(after("issuer.contains:")));
        } else if lower.starts_with("subject.rfc2254:") {
            crit.push(Criterion::SubjectRfc2254(after("subject.rfc2254:")));
        } else if lower.starts_with("issuer.rfc2254.recurse:") {
            crit.push(Criterion::IssuerRfc2254(after("issuer.rfc2254.recurse:")));
        } else if lower.starts_with("issuer.rfc2254:") {
            crit.push(Criterion::IssuerRfc2254(after("issuer.rfc2254:")));
        } else if lower.starts_with("thumbprint:") {
            let rest = after("thumbprint:");
            let mut it = rest.splitn(2, ':');
            if let (Some(alg), Some(hex)) = (it.next(), it.next()) {
                if let (Ok(d), Some(bytes)) = (DigestAlgorithm::parse(alg), decode_hex(hex)) {
                    crit.push(Criterion::Thumbprint(d, bytes));
                }
            }
        } else if lower.starts_with("policyid:") {
            crit.push(Criterion::PolicyId(
                after("policyid:")
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .collect(),
            ));
        } else if lower.starts_with("pseudonym:") {
            let mode = if after("pseudonym:").trim().eq_ignore_ascii_case("only") {
                PseudonymMode::Only
            } else {
                PseudonymMode::AndOthers
            };
            crit.push(Criterion::Pseudonym(mode));
        } else if lower.starts_with("encodedcert:") {
            if let Ok(der) = crate::b64::decode(&after("encodedcert:")) {
                crit.push(Criterion::EncodedCert(der));
            }
        } else if lower.starts_with("ssl:")
            || lower.starts_with("qualified:")
            || lower.starts_with("sscd:")
        {
            crit.push(Criterion::Unsupported);
        }
        // Unknown criteria are ignored ("Se omitira el filtro ... por no estar reconocido").
    }
    if has_ku {
        crit.push(Criterion::KeyUsage(ku));
    }
    (crit, allow_external)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl CertFilter {
    pub fn from_params(params: &Properties) -> Self {
        let mut values: Vec<String> = Vec::new();
        if let Some(v) = params.get_trimmed("filter") {
            values.push(v.to_string());
        } else if let Some(v) = params.get_trimmed("filters") {
            values.push(v.to_string());
        } else {
            let mut i = 1;
            while let Some(v) = params.get_trimmed(&format!("filters.{i}")) {
                values.push(v.to_string());
                i += 1;
            }
        }
        let mut f = CertFilter {
            alternatives: Vec::new(),
            allow_external_stores: true,
            mandatory_certificate: params.get_bool_or("headless", false)
                || params
                    .get("mandatoryCertSelection")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("false")),
        };
        for v in values {
            let (crit, allow) = parse_value(&v);
            f.allow_external_stores &= allow;
            f.alternatives.push(crit);
        }
        if f.alternatives.is_empty() {
            f.alternatives.push(vec![Criterion::NonExpired(true)]);
        }
        f
    }

    /// Parses a single filter value (CLI `-filter`).
    pub fn from_value(value: &str) -> Self {
        let (crit, allow) = parse_value(value);
        CertFilter {
            alternatives: vec![crit],
            allow_external_stores: allow,
            mandatory_certificate: true,
        }
    }

    pub fn matches(&self, cert: &Certificate) -> bool {
        self.matches_at(cert, SystemTime::now())
    }

    pub fn matches_at(&self, cert: &Certificate, now: SystemTime) -> bool {
        self.alternatives
            .iter()
            .any(|group| group.iter().all(|c| criterion_matches(c, cert, now)))
    }
}

fn has_pseudonym(cert: &Certificate) -> bool {
    cert.subject_attr(oids::AT_PSEUDONYM).is_some()
}

fn criterion_matches(c: &Criterion, cert: &Certificate, now: SystemTime) -> bool {
    match c {
        Criterion::DisableExternalStores | Criterion::Unsupported => true,
        Criterion::Dnie => {
            cert.issuer_dn().to_ascii_uppercase().contains("DNIE") && is_signing(cert)
        }
        Criterion::SigningCert => is_signing(cert),
        Criterion::AuthCert => cert.key_usage().is_some_and(|ku| ku[0] && !ku[1]),
        Criterion::KeyUsage(pattern) => {
            let Some(ku) = cert.key_usage() else {
                return pattern.iter().all(Option::is_none);
            };
            pattern
                .iter()
                .zip(ku.iter())
                .all(|(p, v)| p.is_none_or(|p| p == *v))
        }
        Criterion::NonExpired(hide) => !*hide || !cert.is_expired_at(now),
        Criterion::SubjectContains(t) => java_principal(cert, true)
            .to_lowercase()
            .contains(&t.to_lowercase()),
        Criterion::IssuerContains(t) => java_principal(cert, false)
            .to_lowercase()
            .contains(&t.to_lowercase()),
        Criterion::SubjectRfc2254(f) => ldap_match(f, &cert.subject_dn()),
        Criterion::IssuerRfc2254(f) => ldap_match(f, &cert.issuer_dn()),
        Criterion::Thumbprint(d, h) => &cert.thumbprint(*d) == h,
        Criterion::PolicyId(oids_list) => cert
            .extension_value(oids::CERTIFICATE_POLICIES)
            .is_some_and(|raw| oids_list.iter().any(|o| contains_oid(raw, o))),
        Criterion::Pseudonym(PseudonymMode::Only) => has_pseudonym(cert),
        Criterion::Pseudonym(PseudonymMode::AndOthers) => true,
        Criterion::EncodedCert(der) => cert.der() == der.as_slice(),
    }
}

fn is_signing(cert: &Certificate) -> bool {
    cert.key_usage().is_some_and(|ku| ku[1])
}

/// Approximation of `X500Principal.toString()` (RFC 1779-like, `, ` separated, last RDN first).
fn java_principal(cert: &Certificate, subject: bool) -> String {
    let dn = if subject {
        cert.subject_dn()
    } else {
        cert.issuer_dn()
    };
    dn.replace(',', ", ")
}

fn contains_oid(raw: &[u8], oid: &str) -> bool {
    let Ok(o) = oid.parse::<const_oid::ObjectIdentifier>() else {
        return false;
    };
    let needle = o.as_bytes();
    raw.windows(needle.len()).any(|w| w == needle)
}

/// Minimal RFC 2254 matcher: `(attr=value)`, `(&...)`, `(|...)`, `(!...)`, `*` wildcards,
/// against an RFC 4514 DN.
fn ldap_match(filter: &str, dn: &str) -> bool {
    let attrs: Vec<(String, String)> = dn
        .split(',')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    fn eval(f: &str, attrs: &[(String, String)]) -> Option<(bool, usize)> {
        let f = f.trim_start();
        if !f.starts_with('(') {
            return None;
        }
        let inner = &f[1..];
        match inner.chars().next()? {
            '&' | '|' | '!' => {
                let op = inner.chars().next()?;
                let mut pos = 2;
                let mut results = Vec::new();
                while f[pos..].trim_start().starts_with('(') {
                    let skip = f[pos..].len() - f[pos..].trim_start().len();
                    let (r, used) = eval(&f[pos + skip..], attrs)?;
                    results.push(r);
                    pos += skip + used;
                }
                let close = f[pos..].find(')')? + pos + 1;
                let r = match op {
                    '&' => results.iter().all(|r| *r),
                    '|' => results.iter().any(|r| *r),
                    _ => !results.first().copied().unwrap_or(false),
                };
                Some((r, close))
            }
            _ => {
                let end = inner.find(')')?;
                let (k, v) = inner[..end].split_once('=')?;
                let k = k.trim().to_ascii_lowercase();
                let pattern = v.trim().to_lowercase();
                let r = attrs
                    .iter()
                    .filter(|(a, _)| *a == k)
                    .any(|(_, val)| wildcard(&pattern, &val.to_lowercase()));
                Some((r, end + 2))
            }
        }
    }
    eval(filter, &attrs).is_some_and(|(r, _)| r)
}

fn wildcard(pattern: &str, value: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    let mut rest = value;
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        match rest.find(p) {
            Some(pos) if i > 0 || pos == 0 => rest = &rest[pos + p.len()..],
            _ => return false,
        }
    }
    parts.last().is_some_and(|l| l.is_empty()) || rest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_and_wildcards() {
        let dn = "CN=TEST PRUEBA - 99999999R,O=Test,C=ES";
        assert!(ldap_match("(cn=*99999999R)", dn));
        assert!(ldap_match("(&(c=ES)(o=Test))", dn));
        assert!(!ldap_match("(&(c=ES)(o=Other))", dn));
        assert!(ldap_match("(|(c=FR)(o=Test))", dn));
        assert!(ldap_match("(!(c=FR))", dn));
    }

    #[test]
    fn parses_filter_keys() {
        let p = Properties::parse("filters.1=subject.contains:PRUEBA;nonexpired:\nfilters.2=issuer.contains:X\nheadless=true");
        let f = CertFilter::from_params(&p);
        assert_eq!(f.alternatives.len(), 2);
        assert!(f.mandatory_certificate);
        let f = CertFilter::from_params(&Properties::new());
        assert_eq!(f.alternatives, vec![vec![Criterion::NonExpired(true)]]);
    }
}
