//! XAdES (EPES) signatures compatible with `AOXAdESSigner` (jxades layout).
//!
//! Signatures are produced as text with placeholders, parsed with our DOM, digested with our
//! canonicalizer and completed. The pre-sign step yields the canonical `SignedInfo` of each
//! new signature (the PKCS#1 input, `PRE` in triphase) and the document with
//! `====REPLACEME_<i>====` in place of each `SignatureValue` (`BASE` in triphase).

mod config;
pub mod dn;

pub use config::{Packaging, XadesConfig};

use crate::xml::c14n::{self, Method, Options};
use crate::xml::dom::{self, Document};
use crate::CounterSignTarget;
use afirma_core::{
    b64, mime, Certificate, Error, ExtraParams, KeyAlgorithm, Result, SignatureAlgorithm, SignerKey,
};

pub const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const OBJECT_TYPE: &str = "http://www.w3.org/2000/09/xmldsig#Object";
const BASE64_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const ENVELOPED_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XPATH_TRANSFORM: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const XPATH_NOT_SIGNATURE: &str = "not(ancestor-or-self::ds:Signature)";
const COUNTERSIGNED_TYPE: &str = "http://uri.etsi.org/01903#CountersignedSignature";
const XML_OID: &str = "1.2.840.10003.5.109.10";

/// Placeholder used for each signature value, as in the original triphase `BASE`.
pub fn signature_value_placeholder(i: usize) -> String {
    format!("====REPLACEME_{i}====")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transform {
    Base64,
    C14n(String),
    Enveloped,
    XPathNotSignature,
}

#[derive(Clone, Debug)]
struct RefSpec {
    id: Option<String>,
    uri: String,
    type_uri: Option<String>,
    transforms: Vec<Transform>,
    token: String,
    /// `Id` of the `ds:Signature` holding this reference (for the enveloped transform).
    signature_id: String,
}

#[derive(Clone, Debug)]
struct DataObjectFormat {
    reference_id: String,
    mime_type: String,
    oid: Option<String>,
    encoding: Option<String>,
}

/// Output of the pre-sign step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XadesPreSign {
    /// Document text with digests filled and `====REPLACEME_<i>====` signature values.
    pub base: String,
    /// Declared document encoding (output is re-encoded with it).
    pub encoding: Option<String>,
    /// Canonical SignedInfo of each new signature, in placeholder order.
    pub signed_infos: Vec<Vec<u8>>,
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
    out
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn signing_time(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// RSA modulus and exponent (unsigned big-endian) from the certificate key.
fn rsa_key_value(cert: &Certificate) -> Option<(Vec<u8>, Vec<u8>)> {
    use crate::asn1::read_header;
    let spki = cert.x509().tbs_certificate().subject_public_key_info();
    let key = spki.subject_public_key.raw_bytes();
    let (_, h, _) = read_header(key)?;
    let mut rest = &key[h..];
    let mut ints = Vec::new();
    for _ in 0..2 {
        let (tag, hh, l) = read_header(rest)?;
        if tag != 0x02 {
            return None;
        }
        let mut v = rest[hh..hh + l].to_vec();
        while v.len() > 1 && v[0] == 0 {
            v.remove(0);
        }
        ints.push(v);
        rest = &rest[hh + l..];
    }
    Some((ints.remove(0), ints.remove(0)))
}

fn transforms_xml(transforms: &[Transform]) -> String {
    if transforms.is_empty() {
        return String::new();
    }
    let mut s = String::from("<ds:Transforms>");
    for t in transforms {
        match t {
            Transform::Base64 => s.push_str(&format!("<ds:Transform Algorithm=\"{BASE64_TRANSFORM}\"/>")),
            Transform::C14n(u) => s.push_str(&format!("<ds:Transform Algorithm=\"{u}\"/>")),
            Transform::Enveloped => s.push_str(&format!("<ds:Transform Algorithm=\"{ENVELOPED_TRANSFORM}\"/>")),
            Transform::XPathNotSignature => s.push_str(&format!(
                "<ds:Transform Algorithm=\"{XPATH_TRANSFORM}\"><ds:XPath xmlns:ds=\"{DS_NS}\">{XPATH_NOT_SIGNATURE}</ds:XPath></ds:Transform>"
            )),
        }
    }
    s.push_str("</ds:Transforms>");
    s
}

fn reference_xml(r: &RefSpec, digest_uri: &str) -> String {
    let mut s = String::from("<ds:Reference");
    if let Some(id) = &r.id {
        s.push_str(&format!(" Id=\"{id}\""));
    }
    if let Some(t) = &r.type_uri {
        s.push_str(&format!(" Type=\"{t}\""));
    }
    s.push_str(&format!(" URI=\"{}\">", escape(&r.uri)));
    s.push_str(&transforms_xml(&r.transforms));
    s.push_str(&format!(
        "<ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
        r.token
    ));
    s
}

struct Builder<'a> {
    cfg: &'a XadesConfig,
    chain: &'a [Certificate],
    algo: SignatureAlgorithm,
    time: time::OffsetDateTime,
    token_counter: usize,
    refs: Vec<RefSpec>,
    signatures: Vec<String>,
}

impl<'a> Builder<'a> {
    fn new(
        cfg: &'a XadesConfig,
        chain: &'a [Certificate],
        algo: SignatureAlgorithm,
        time: time::OffsetDateTime,
    ) -> Self {
        Self {
            cfg,
            chain,
            algo,
            time,
            token_counter: 0,
            refs: Vec::new(),
            signatures: Vec::new(),
        }
    }

    fn token(&mut self) -> String {
        self.token_counter += 1;
        format!("@@DIGEST-{}@@", self.token_counter)
    }

    /// Builds one `ds:Signature` element. `data_refs` carry everything but the token and the
    /// signature id, which are assigned here.
    fn signature(
        &mut self,
        mut data_refs: Vec<RefSpec>,
        dofs: Vec<DataObjectFormat>,
        objects: &str,
        declare_ds_after_id: bool,
    ) -> Result<String> {
        let cfg = self.cfg;
        let base = format!("Signature-{}", uuid());
        let sig_id = format!("{base}-Signature");
        let sp_id = format!("{base}-SignedProperties");
        let ki_id = format!("{base}-KeyInfo");
        let sv_id = format!("{base}-SignatureValue");
        let qp_id = format!("{base}-QualifyingProperties");
        let digest_uri = cfg.references_digest.xml_uri();
        for r in data_refs.iter_mut() {
            r.token = self.token();
            r.signature_id = sig_id.clone();
        }
        let sp_ref = RefSpec {
            id: None,
            uri: format!("#{sp_id}"),
            type_uri: Some(cfg.signed_properties_type.clone()),
            transforms: Vec::new(),
            token: self.token(),
            signature_id: sig_id.clone(),
        };
        let mut all_refs = data_refs.clone();
        all_refs.push(sp_ref);
        if !cfg.keep_key_info_unsigned {
            all_refs.push(RefSpec {
                id: None,
                uri: format!("#{ki_id}"),
                type_uri: None,
                transforms: Vec::new(),
                token: self.token(),
                signature_id: sig_id.clone(),
            });
        }
        let cert = &self.chain[0];
        let mut s = String::new();
        if declare_ds_after_id {
            s.push_str(&format!(
                "<ds:Signature Id=\"{sig_id}\" xmlns:ds=\"{DS_NS}\">"
            ));
        } else {
            s.push_str(&format!(
                "<ds:Signature xmlns:ds=\"{DS_NS}\" Id=\"{sig_id}\">"
            ));
        }
        s.push_str("<ds:SignedInfo>");
        s.push_str(&format!(
            "<ds:CanonicalizationMethod Algorithm=\"{}\"/>",
            cfg.signed_info_c14n
        ));
        s.push_str(&format!(
            "<ds:SignatureMethod Algorithm=\"{}\"/>",
            self.algo.xml_uri()
        ));
        for r in &all_refs {
            s.push_str(&reference_xml(r, digest_uri));
        }
        s.push_str("</ds:SignedInfo>");
        s.push_str(&format!(
            "<ds:SignatureValue Id=\"{sv_id}\">{}</ds:SignatureValue>",
            signature_value_placeholder(self.signatures.len())
        ));
        // KeyInfo.
        s.push_str(&format!("<ds:KeyInfo Id=\"{ki_id}\">"));
        if cfg.add_key_name {
            s.push_str(&format!(
                "<ds:KeyName>{}</ds:KeyName>",
                escape(&cert.subject_dn())
            ));
        }
        s.push_str("<ds:X509Data>");
        let certs = if cfg.only_signing_certificate {
            &self.chain[..1]
        } else {
            self.chain
        };
        for c in certs {
            s.push_str(&format!(
                "<ds:X509Certificate>{}</ds:X509Certificate>",
                b64::encode(c.der())
            ));
        }
        if cfg.add_issuer_serial {
            s.push_str(&format!(
                "<ds:X509IssuerSerial><ds:X509IssuerName>{}</ds:X509IssuerName><ds:X509SerialNumber>{}</ds:X509SerialNumber></ds:X509IssuerSerial>",
                escape(&dn::issuer_name(cert)),
                dn::serial_decimal(cert)
            ));
        }
        s.push_str("</ds:X509Data>");
        if cfg.add_key_value && self.algo.key == KeyAlgorithm::Rsa {
            if let Some((n, e)) = rsa_key_value(cert) {
                s.push_str(&format!(
                    "<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>{}</ds:Modulus><ds:Exponent>{}</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>",
                    b64::encode(&n),
                    b64::encode(&e)
                ));
            }
        }
        s.push_str("</ds:KeyInfo>");
        s.push_str(objects);
        // QualifyingProperties.
        s.push_str(&format!(
            "<ds:Object><xades:QualifyingProperties xmlns:xades=\"{}\" Id=\"{qp_id}\" Target=\"#{sig_id}\" xmlns:ds=\"{DS_NS}\">",
            cfg.xades_ns
        ));
        s.push_str(&format!(
            "<xades:SignedProperties Id=\"{sp_id}\"><xades:SignedSignatureProperties>"
        ));
        s.push_str(&format!(
            "<xades:SigningTime>{}</xades:SigningTime>",
            signing_time(self.time)
        ));
        s.push_str(&format!(
            "<xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest><xades:IssuerSerial><ds:X509IssuerName>{}</ds:X509IssuerName><ds:X509SerialNumber>{}</ds:X509SerialNumber></xades:IssuerSerial></xades:Cert></xades:SigningCertificate>",
            b64::encode(&cfg.references_digest.digest(cert.der())),
            escape(&dn::issuer_name(cert)),
            dn::serial_decimal(cert)
        ));
        if let Some(p) = &cfg.policy {
            let id = if p.identifier.contains(':') || p.identifier.contains('/') {
                p.identifier.clone()
            } else {
                format!("urn:oid:{}", p.identifier)
            };
            s.push_str(
                "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId>",
            );
            s.push_str(&format!(
                "<xades:Identifier>{}</xades:Identifier>",
                escape(&id)
            ));
            match &p.description {
                Some(d) => s.push_str(&format!(
                    "<xades:Description>{}</xades:Description>",
                    escape(d)
                )),
                None => s.push_str("<xades:Description/>"),
            }
            s.push_str("</xades:SigPolicyId>");
            let alg = p
                .hash_algorithm
                .unwrap_or(afirma_core::DigestAlgorithm::Sha1);
            s.push_str(&format!(
                "<xades:SigPolicyHash><ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue>{}</ds:DigestValue></xades:SigPolicyHash>",
                alg.xml_uri(),
                escape(p.hash.as_deref().unwrap_or(""))
            ));
            if let Some(q) = &p.qualifier {
                s.push_str(&format!(
                    "<xades:SigPolicyQualifiers><xades:SigPolicyQualifier><xades:SPURI>{}</xades:SPURI></xades:SigPolicyQualifier></xades:SigPolicyQualifiers>",
                    escape(q)
                ));
            }
            s.push_str("</xades:SignaturePolicyId></xades:SignaturePolicyIdentifier>");
        }
        if cfg.city.is_some()
            || cfg.province.is_some()
            || cfg.postal_code.is_some()
            || cfg.country.is_some()
        {
            s.push_str("<xades:SignatureProductionPlace>");
            for (tag, v) in [
                ("City", &cfg.city),
                ("StateOrProvince", &cfg.province),
                ("PostalCode", &cfg.postal_code),
                ("CountryName", &cfg.country),
            ] {
                if let Some(v) = v {
                    s.push_str(&format!("<xades:{tag}>{}</xades:{tag}>", escape(v)));
                }
            }
            s.push_str("</xades:SignatureProductionPlace>");
        }
        if !cfg.claimed_roles.is_empty() {
            s.push_str("<xades:SignerRole><xades:ClaimedRoles>");
            for r in &cfg.claimed_roles {
                s.push_str(&format!(
                    "<xades:ClaimedRole>{}</xades:ClaimedRole>",
                    escape(r)
                ));
            }
            s.push_str("</xades:ClaimedRoles></xades:SignerRole>");
        }
        s.push_str("</xades:SignedSignatureProperties>");
        if !dofs.is_empty() {
            s.push_str("<xades:SignedDataObjectProperties>");
            for d in &dofs {
                s.push_str(&format!(
                    "<xades:DataObjectFormat ObjectReference=\"#{}\"><xades:Description/>",
                    d.reference_id
                ));
                if let Some(oid) = &d.oid {
                    s.push_str(&format!(
                        "<xades:ObjectIdentifier><xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:{oid}</xades:Identifier><xades:Description/></xades:ObjectIdentifier>"
                    ));
                }
                s.push_str(&format!(
                    "<xades:MimeType>{}</xades:MimeType>",
                    escape(&d.mime_type)
                ));
                match &d.encoding {
                    Some(e) => {
                        s.push_str(&format!("<xades:Encoding>{}</xades:Encoding>", escape(e)))
                    }
                    None => s.push_str("<xades:Encoding/>"),
                }
                s.push_str("</xades:DataObjectFormat>");
            }
            s.push_str("</xades:SignedDataObjectProperties>");
        }
        s.push_str(
            "</xades:SignedProperties></xades:QualifyingProperties></ds:Object></ds:Signature>",
        );
        self.refs.extend(all_refs);
        self.signatures.push(sig_id);
        Ok(s)
    }

    /// Computes every reference digest and the canonical SignedInfo of each new signature.
    fn finish(self, text: String, encoding: Option<String>) -> Result<XadesPreSign> {
        let doc = Document::parse_str(text.clone(), encoding.clone())?;
        let mut filled = text;
        for r in &self.refs {
            let digest = reference_digest(
                &doc,
                &r.uri,
                &r.transforms,
                &r.signature_id,
                self.cfg.references_digest,
            )?;
            filled = filled.replacen(&r.token, &b64::encode(&digest), 1);
        }
        let doc = Document::parse_str(filled.clone(), encoding.clone())?;
        let (method, comments) =
            Method::from_uri(&self.cfg.signed_info_c14n).unwrap_or((Method::Inclusive, false));
        let mut signed_infos = Vec::new();
        for sig in &self.signatures {
            let sig_el = doc
                .find_by_id(sig)
                .ok_or_else(|| Error::Encoding(format!("no se encuentra la firma {sig}")))?;
            let si = doc
                .element_children(sig_el)
                .find(|&c| doc.is_element(c, DS_NS, "SignedInfo"))
                .ok_or_else(|| Error::Encoding("firma sin SignedInfo".into()))?;
            let canon = c14n::canonicalize_element(
                &doc,
                si,
                Options {
                    method,
                    with_comments: comments,
                    exclude: &c14n::no_exclusion,
                },
            );
            signed_infos.push(canon.into_bytes());
        }
        Ok(XadesPreSign {
            base: filled,
            encoding,
            signed_infos,
        })
    }
}

/// Dereferences a same-document URI and applies the transforms, returning the digest.
pub fn reference_digest(
    doc: &Document,
    uri: &str,
    transforms: &[Transform],
    own_signature_id: &str,
    digest: afirma_core::DigestAlgorithm,
) -> Result<Vec<u8>> {
    let target = if uri.is_empty() {
        None
    } else {
        let id = uri.strip_prefix('#').ok_or_else(|| {
            Error::UnsupportedOperation(format!("referencia externa no soportada: {uri}"))
        })?;
        Some(doc.find_by_id(id).ok_or_else(|| {
            Error::InvalidSignature(format!("no se encuentra el nodo referenciado {uri}"))
        })?)
    };
    if transforms.first() == Some(&Transform::Base64) {
        let text: String = match target {
            Some(t) => doc.text_content(t),
            None => doc.text_content(doc.root),
        };
        let raw = b64::decode(&text).map_err(|e| {
            Error::InvalidData(format!("Base64 invalido en el objeto firmado: {e}"))
        })?;
        return Ok(digest.digest(&raw));
    }
    let xpath = transforms.contains(&Transform::XPathNotSignature);
    let enveloped = transforms.contains(&Transform::Enveloped);
    let own = own_signature_id.to_string();
    let exclude = move |d: &Document, n: usize| -> bool {
        if !d.is_element(n, DS_NS, "Signature") {
            return false;
        }
        if xpath {
            return true;
        }
        enveloped && d.attr(n, "Id") == Some(own.as_str())
    };
    let (method, comments) = transforms
        .iter()
        .find_map(|t| match t {
            Transform::C14n(u) => Method::from_uri(u),
            _ => None,
        })
        .unwrap_or((Method::Inclusive, false));
    // Without an explicit c14n transform, a same-document reference is still converted with
    // inclusive C14N (comments removed for URI="" and "#id").
    let opts = Options {
        method,
        with_comments: comments && !uri.is_empty(),
        exclude: &exclude,
    };
    let canon = match target {
        Some(t) => c14n::canonicalize_element(doc, t, opts),
        None => c14n::canonicalize_document(doc, opts),
    };
    Ok(digest.digest(canon.as_bytes()))
}

/// Applies the PKCS#1 signatures to the pre-sign output.
pub fn postsign(pre: &XadesPreSign, pkcs1: &[Vec<u8>]) -> Result<Vec<u8>> {
    if pkcs1.len() != pre.signed_infos.len() {
        return Err(Error::InvalidData(
            "numero de firmas PKCS#1 incorrecto".into(),
        ));
    }
    let mut text = pre.base.clone();
    for (i, s) in pkcs1.iter().enumerate() {
        let ph = signature_value_placeholder(i);
        if !text.contains(&ph) {
            return Err(Error::InvalidData(format!("no se encuentra {ph}")));
        }
        text = text.replacen(&ph, &b64::encode(s), 1);
    }
    Ok(dom::encode(&text, pre.encoding.as_deref()))
}

fn finish_with_key(
    pre: XadesPreSign,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
) -> Result<Vec<u8>> {
    let sigs = pre
        .signed_infos
        .iter()
        .map(|si| key.sign(algo.digest, si))
        .collect::<Result<Vec<_>>>()?;
    postsign(&pre, &sigs)
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

fn data_format(cfg: &XadesConfig, data: &[u8], is_xml: bool) -> (String, Option<String>) {
    let mime = cfg.mime_type.clone().unwrap_or_else(|| {
        if is_xml {
            "text/xml".to_string()
        } else {
            mime::detect(data).mime_type.to_string()
        }
    });
    let oid = cfg.content_type_oid.clone().or_else(|| {
        let o = mime::mime_to_oid(&mime);
        (o != mime::DEFAULT_CONTENT_OID_DATA).then_some(o)
    });
    (mime, oid)
}

fn parse_xml_data(data: &[u8]) -> Option<Document> {
    if !mime::is_xml(data) {
        return None;
    }
    Document::parse(data).ok()
}

/// Inserts `insert` just before the end tag of element `el` (handling `<a/>`).
fn insert_before_end(doc: &Document, el: usize, insert: &str) -> String {
    let node = doc.node(el);
    let name = doc.name(el).unwrap_or_default();
    let src = &doc.source;
    let self_closing =
        src[node.span.0..node.span.1].ends_with("/>") && node.content_end == node.span.1 - 2;
    if self_closing {
        let mut s = String::with_capacity(src.len() + insert.len());
        s.push_str(&src[..node.content_end]);
        s.push('>');
        s.push_str(insert);
        s.push_str(&format!("</{name}>"));
        s.push_str(&src[node.span.1..]);
        s
    } else {
        let mut s = String::with_capacity(src.len() + insert.len());
        s.push_str(&src[..node.content_end]);
        s.push_str(insert);
        s.push_str(&src[node.content_end..]);
        s
    }
}

// ---------------------------------------------------------------------------------------------
// Sign
// ---------------------------------------------------------------------------------------------

pub fn presign_sign(
    data: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    time: time::OffsetDateTime,
) -> Result<XadesPreSign> {
    let cfg = XadesConfig::from_params(params)?;
    let mut b = Builder::new(&cfg, chain, algo, time);
    let xml = parse_xml_data(data);
    let ref_id = format!("Reference-{}", uuid());
    let c14n_t = || cfg.c14n_transform.clone().map(Transform::C14n);
    match cfg.packaging {
        Packaging::Enveloping => {
            let obj_id = format!("Object-{}", uuid());
            let (mime_type, oid) = data_format(&cfg, data, xml.is_some());
            let (object, transforms, encoding) = match &xml {
                Some(doc) => (
                    format!(
                        "<ds:Object Id=\"{obj_id}\" MimeType=\"{}\">{}</ds:Object>",
                        escape(&mime_type),
                        doc.source_without_declaration().trim()
                    ),
                    c14n_t().into_iter().collect(),
                    None,
                ),
                None => (
                    format!(
                        "<ds:Object Encoding=\"{BASE64_TRANSFORM}\" Id=\"{obj_id}\" MimeType=\"{}\">{}</ds:Object>",
                        escape(&mime_type),
                        b64::encode(data)
                    ),
                    vec![Transform::Base64],
                    Some(cfg.encoding.clone().unwrap_or_else(|| BASE64_TRANSFORM.to_string())),
                ),
            };
            let r = RefSpec {
                id: Some(ref_id.clone()),
                uri: format!("#{obj_id}"),
                type_uri: Some(OBJECT_TYPE.to_string()),
                transforms,
                token: String::new(),
                signature_id: String::new(),
            };
            let dof = DataObjectFormat {
                reference_id: ref_id,
                mime_type,
                oid,
                encoding,
            };
            let sig = b.signature(vec![r], vec![dof], &object, false)?;
            b.finish(format!("{XML_DECL}{sig}"), None)
        }
        Packaging::Detached => {
            let content_id = format!("CONTENT-{}", uuid());
            let root_id = format!("{}-Root-{}", cfg.root_name, uuid());
            let (mime_type, oid) = data_format(&cfg, data, xml.is_some());
            let (content, transforms, encoding) = match &xml {
                Some(doc) => (
                    format!(
                        "<CONTENT Id=\"{content_id}\" MimeType=\"{}\">{}</CONTENT>",
                        escape(&mime_type),
                        doc.source_without_declaration().trim()
                    ),
                    c14n_t().into_iter().collect(),
                    None,
                ),
                None => (
                    format!(
                        "<CONTENT Encoding=\"{BASE64_TRANSFORM}\" Id=\"{content_id}\" MimeType=\"{}\">{}</CONTENT>",
                        escape(&mime_type),
                        b64::encode(data)
                    ),
                    vec![Transform::Base64],
                    Some(cfg.encoding.clone().unwrap_or_else(|| BASE64_TRANSFORM.to_string())),
                ),
            };
            let r = RefSpec {
                id: Some(ref_id.clone()),
                uri: format!("#{content_id}"),
                type_uri: None,
                transforms,
                token: String::new(),
                signature_id: String::new(),
            };
            let dof = DataObjectFormat {
                reference_id: ref_id,
                mime_type,
                oid,
                encoding,
            };
            let sig = b.signature(vec![r], vec![dof], "", false)?;
            let root = &cfg.root_name;
            b.finish(
                format!("{XML_DECL}<{root} Id=\"{root_id}\">{content}{sig}</{root}>"),
                None,
            )
        }
        Packaging::Enveloped => {
            let doc = xml.ok_or_else(|| {
                Error::InvalidData(
                    "La firma XAdES Enveloped solo es aplicable a documentos XML".into(),
                )
            })?;
            let uri = doc
                .attr(doc.root, "Id")
                .map(|id| format!("#{id}"))
                .unwrap_or_default();
            let mut transforms = vec![Transform::Enveloped];
            if !cfg.facturae {
                if let Some(t) = c14n_t() {
                    transforms.push(t);
                }
                if !cfg.avoid_xpath_on_enveloped {
                    transforms.push(Transform::XPathNotSignature);
                }
            }
            let (mime_type, oid) = data_format(&cfg, data, true);
            let r = RefSpec {
                id: Some(ref_id.clone()),
                uri,
                type_uri: None,
                transforms,
                token: String::new(),
                signature_id: String::new(),
            };
            let dof = DataObjectFormat {
                reference_id: ref_id,
                mime_type,
                oid,
                encoding: None,
            };
            let sig = b.signature(vec![r], vec![dof], "", false)?;
            let text = insert_before_end(&doc, doc.root, &sig);
            b.finish(text, doc.encoding.clone())
        }
    }
}

pub fn sign(
    data: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let pre = presign_sign(data, key.certificate_chain(), algo, params, now())?;
    finish_with_key(pre, key, algo)
}

// ---------------------------------------------------------------------------------------------
// Existing signatures
// ---------------------------------------------------------------------------------------------

/// `ds:Signature` elements that are signatures (not inside XAdES timestamps).
pub fn signatures(doc: &Document) -> Vec<usize> {
    doc.descendants(doc.root)
        .into_iter()
        .filter(|&n| doc.is_element(n, DS_NS, "Signature"))
        .filter(|&n| {
            let p = doc.node(n).parent;
            !p.is_some_and(|p| {
                doc.expanded_name(p)
                    .is_some_and(|(_, l)| l.ends_with("TimeStamp"))
            })
        })
        .collect()
}

pub fn is_xades(data: &[u8]) -> bool {
    if !mime::is_xml(data) {
        return false;
    }
    let Ok(doc) = Document::parse(data) else {
        return false;
    };
    signatures(&doc).iter().any(|&s| {
        doc.descendants(s).into_iter().any(|n| {
            doc.expanded_name(n)
                .is_some_and(|(_, l)| l == "QualifyingProperties")
        })
    })
}

fn child(doc: &Document, el: usize, ns: &str, local: &str) -> Option<usize> {
    doc.element_children(el)
        .find(|&c| doc.is_element(c, ns, local))
}

/// Data references (not SignedProperties/KeyInfo) of a signature: (URI, Type, transforms).
fn data_references(doc: &Document, sig: usize) -> Vec<(String, Option<String>, Vec<Transform>)> {
    let Some(si) = child(doc, sig, DS_NS, "SignedInfo") else {
        return Vec::new();
    };
    doc.element_children(si)
        .filter(|&r| doc.is_element(r, DS_NS, "Reference"))
        .filter_map(|r| {
            let t = doc.attr(r, "Type").map(str::to_string);
            if t.as_deref()
                .is_some_and(|t| t.ends_with("#SignedProperties"))
            {
                return None;
            }
            let uri = doc.attr(r, "URI").unwrap_or("").to_string();
            let ki = child(doc, sig, DS_NS, "KeyInfo")
                .and_then(|k| doc.attr(k, "Id").map(|i| format!("#{i}")));
            if ki.as_deref() == Some(uri.as_str()) {
                return None;
            }
            let transforms = child(doc, r, DS_NS, "Transforms")
                .map(|ts| {
                    doc.element_children(ts)
                        .filter_map(|t| match doc.attr(t, "Algorithm")? {
                            BASE64_TRANSFORM => Some(Transform::Base64),
                            ENVELOPED_TRANSFORM => Some(Transform::Enveloped),
                            XPATH_TRANSFORM => Some(Transform::XPathNotSignature),
                            u if Method::from_uri(u).is_some() => {
                                Some(Transform::C14n(u.to_string()))
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some((uri, t, transforms))
        })
        .collect()
}

pub fn presign_cosign(
    signature: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    time: time::OffsetDateTime,
) -> Result<XadesPreSign> {
    let doc = Document::parse(signature)?;
    let sigs = signatures(&doc);
    let first = *sigs
        .first()
        .ok_or_else(|| Error::InvalidSignature("El XML no contiene firmas".into()))?;
    let refs = data_references(&doc, first);
    let (uri, type_uri, transforms) = refs
        .into_iter()
        .next()
        .ok_or_else(|| Error::InvalidSignature("La firma no referencia datos".into()))?;
    let mut cfg = XadesConfig::from_params(params)?;
    let ref_id = format!("Reference-{}", uuid());

    // Enveloping: the data object lives inside the signature; sign a copy in a new signature.
    if type_uri.as_deref() == Some(OBJECT_TYPE) {
        let obj = doc
            .find_by_id(uri.trim_start_matches('#'))
            .ok_or_else(|| Error::InvalidSignature("No se encuentra el objeto firmado".into()))?;
        let data: Vec<u8> = if doc.attr(obj, "Encoding") == Some(BASE64_TRANSFORM)
            || transforms.first() == Some(&Transform::Base64)
        {
            b64::decode(&doc.text_content(obj)).map_err(|e| Error::InvalidData(e.to_string()))?
        } else {
            let node = doc.node(obj);
            let open_end = doc.source[node.span.0..]
                .find('>')
                .map(|i| node.span.0 + i + 1)
                .unwrap_or(node.span.0);
            doc.source.as_bytes()[open_end..node.content_end].to_vec()
        };
        cfg.packaging = Packaging::Enveloping;
        if cfg.mime_type.is_none() {
            cfg.mime_type = doc.attr(obj, "MimeType").map(str::to_string);
        }
        let mut b = Builder::new(&cfg, chain, algo, time);
        let xml = parse_xml_data(&data).is_some();
        let obj_id = format!("Object-{}", uuid());
        let (mime_type, oid) = data_format(&cfg, &data, xml);
        let (object, tr, encoding) = if xml {
            (
                format!(
                    "<ds:Object Id=\"{obj_id}\" MimeType=\"{}\">{}</ds:Object>",
                    escape(&mime_type),
                    String::from_utf8_lossy(&data)
                ),
                cfg.c14n_transform
                    .clone()
                    .map(Transform::C14n)
                    .into_iter()
                    .collect(),
                None,
            )
        } else {
            (
                format!(
                    "<ds:Object Encoding=\"{BASE64_TRANSFORM}\" Id=\"{obj_id}\" MimeType=\"{}\">{}</ds:Object>",
                    escape(&mime_type),
                    b64::encode(&data)
                ),
                vec![Transform::Base64],
                Some(BASE64_TRANSFORM.to_string()),
            )
        };
        let r = RefSpec {
            id: Some(ref_id.clone()),
            uri: format!("#{obj_id}"),
            type_uri: Some(OBJECT_TYPE.into()),
            transforms: tr,
            token: String::new(),
            signature_id: String::new(),
        };
        let dof = DataObjectFormat {
            reference_id: ref_id,
            mime_type,
            oid,
            encoding,
        };
        let sig = b.signature(vec![r], vec![dof], &object, false)?;
        let text = if doc.is_element(doc.root, DS_NS, "Signature") {
            format!(
                "{XML_DECL}<{} Id=\"AfirmaRoot-{}\">{}{sig}</{}>",
                cfg.root_name,
                uuid(),
                doc.outer_source(doc.root),
                cfg.root_name
            )
        } else {
            insert_before_end(&doc, doc.root, &sig)
        };
        return b.finish(text, doc.encoding.clone());
    }

    // Detached / enveloped: a new signature next to the existing ones with the same reference.
    let mut b = Builder::new(&cfg, chain, algo, time);
    let target = if uri.is_empty() {
        Some(doc.root)
    } else {
        doc.find_by_id(uri.trim_start_matches('#'))
    };
    let mime_type = target
        .and_then(|t| doc.attr(t, "MimeType").map(str::to_string))
        .or(cfg.mime_type.clone())
        .unwrap_or_else(|| "text/xml".to_string());
    let base64 = transforms.first() == Some(&Transform::Base64);
    let oid = cfg.content_type_oid.clone().or_else(|| {
        let o = mime::mime_to_oid(&mime_type);
        (o != mime::DEFAULT_CONTENT_OID_DATA).then_some(o)
    });
    let r = RefSpec {
        id: Some(ref_id.clone()),
        uri: uri.clone(),
        type_uri: None,
        transforms,
        token: String::new(),
        signature_id: String::new(),
    };
    let dof = DataObjectFormat {
        reference_id: ref_id,
        mime_type,
        oid,
        encoding: base64.then(|| BASE64_TRANSFORM.to_string()),
    };
    let sig = b.signature(vec![r], vec![dof], "", false)?;
    let parent = doc.node(first).parent.unwrap_or(doc.root);
    let text = insert_before_end(&doc, parent, &sig);
    b.finish(text, doc.encoding.clone())
}

pub fn cosign(
    signature: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let pre = presign_cosign(signature, key.certificate_chain(), algo, params, now())?;
    finish_with_key(pre, key, algo)
}

// ---------------------------------------------------------------------------------------------
// Countersign
// ---------------------------------------------------------------------------------------------

fn qualifying_properties(doc: &Document, sig: usize) -> Option<usize> {
    doc.element_children(sig)
        .filter(|&o| doc.is_element(o, DS_NS, "Object"))
        .find_map(|o| {
            doc.element_children(o).find(|&q| {
                doc.expanded_name(q)
                    .is_some_and(|(_, l)| l == "QualifyingProperties")
            })
        })
}

fn direct_countersignatures(doc: &Document, sig: usize) -> Vec<usize> {
    let Some(qp) = qualifying_properties(doc, sig) else {
        return Vec::new();
    };
    doc.descendants(qp)
        .into_iter()
        .filter(|&n| {
            doc.expanded_name(n)
                .is_some_and(|(_, l)| l == "CounterSignature")
        })
        .filter_map(|cs| {
            doc.element_children(cs)
                .find(|&s| doc.is_element(s, DS_NS, "Signature"))
        })
        .filter(|&s| {
            // Only countersignatures whose closest enclosing signature is `sig`.
            let mut cur = doc.node(s).parent;
            while let Some(p) = cur {
                if doc.is_element(p, DS_NS, "Signature") {
                    return p == sig;
                }
                cur = doc.node(p).parent;
            }
            false
        })
        .collect()
}

pub fn presign_countersign(
    signature: &[u8],
    target: CounterSignTarget,
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    time: time::OffsetDateTime,
) -> Result<XadesPreSign> {
    let doc = Document::parse(signature)?;
    let all = signatures(&doc);
    if all.is_empty() {
        return Err(Error::InvalidSignature("El XML no contiene firmas".into()));
    }
    let targets: Vec<usize> = match target {
        CounterSignTarget::Tree => all.clone(),
        CounterSignTarget::Leafs => all
            .iter()
            .copied()
            .filter(|&s| direct_countersignatures(&doc, s).is_empty())
            .collect(),
        _ => {
            return Err(Error::UnsupportedOperation(
                "Solo se soporta contrafirmar el arbol o las hojas".into(),
            ))
        }
    };
    let cfg = XadesConfig::from_params(params)?;
    let old_ns = cfg.xades_ns.contains("v1.1.1") || cfg.xades_ns.contains("v1.2.2");
    let mut b = Builder::new(&cfg, chain, algo, time);
    let mut inserts: Vec<(usize, String)> = Vec::new();
    for &t in &targets {
        let sv = child(&doc, t, DS_NS, "SignatureValue")
            .and_then(|v| doc.attr(v, "Id"))
            .ok_or_else(|| {
                Error::InvalidSignature(
                    "La firma a contrafirmar no tiene identificador en SignatureValue".into(),
                )
            })?
            .to_string();
        let qp = qualifying_properties(&doc, t)
            .ok_or_else(|| Error::InvalidSignature("La firma a contrafirmar no es XAdES".into()))?;
        let prefix = doc
            .name(qp)
            .and_then(|n| n.split_once(':').map(|(p, _)| p.to_string()));
        let px = prefix.map(|p| format!("{p}:")).unwrap_or_default();
        let ref_id = format!("Reference-{}", uuid());
        let r = RefSpec {
            id: Some(ref_id.clone()),
            uri: format!("#{sv}"),
            type_uri: (!old_ns).then(|| COUNTERSIGNED_TYPE.to_string()),
            transforms: cfg
                .c14n_transform
                .clone()
                .map(Transform::C14n)
                .into_iter()
                .collect(),
            token: String::new(),
            signature_id: String::new(),
        };
        let dof = DataObjectFormat {
            reference_id: ref_id,
            mime_type: "text/xml".into(),
            oid: Some(XML_OID.into()),
            encoding: None,
        };
        let sig = b.signature(vec![r], vec![dof], "", true)?;
        let cs = format!("<{px}CounterSignature>{sig}</{px}CounterSignature>");
        // Where to insert.
        let up = doc.element_children(qp).find(|&c| {
            doc.expanded_name(c)
                .is_some_and(|(_, l)| l == "UnsignedProperties")
        });
        let (at, text) = match up {
            Some(up) => {
                let usp = doc
                    .element_children(up)
                    .find(|&c| doc.expanded_name(c).is_some_and(|(_, l)| l == "UnsignedSignatureProperties"));
                match usp {
                    Some(usp) => (usp, cs),
                    None => (up, format!("<{px}UnsignedSignatureProperties>{cs}</{px}UnsignedSignatureProperties>")),
                }
            }
            None => (
                qp,
                format!("<{px}UnsignedProperties><{px}UnsignedSignatureProperties>{cs}</{px}UnsignedSignatureProperties></{px}UnsignedProperties>"),
            ),
        };
        inserts.push((at, text));
    }
    // Apply insertions from the end of the document backwards so offsets stay valid.
    let mut positions: Vec<(usize, usize, String)> = inserts
        .into_iter()
        .map(|(el, text)| (doc.node(el).content_end, el, text))
        .collect();
    positions.sort_by_key(|p| std::cmp::Reverse(p.0));
    let mut out = doc.source.clone();
    for (pos, el, text) in positions {
        let node = doc.node(el);
        if node.content_end == node.span.1 - 2
            && doc.source[node.span.0..node.span.1].ends_with("/>")
        {
            let name = doc.name(el).unwrap_or_default();
            out.replace_range(pos..node.span.1, &format!(">{text}</{name}>"));
        } else {
            out.insert_str(pos, &text);
        }
    }
    b.finish(out, doc.encoding.clone())
}

pub fn countersign(
    signature: &[u8],
    target: CounterSignTarget,
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let pre = presign_countersign(
        signature,
        target,
        key.certificate_chain(),
        algo,
        params,
        now(),
    )?;
    finish_with_key(pre, key, algo)
}
