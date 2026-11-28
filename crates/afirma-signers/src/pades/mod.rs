//! PAdES signatures (ETSI.CAdES.detached / adbe.pkcs7.detached), compatible with `AOPDFSigner`.
//!
//! Deviation from the original (documented in `docs/compatibility.md`): the signature is
//! always added as an incremental update, so the original bytes are never rewritten.
//! The output is deterministic for a given (PDF, parameters, certificate, time, file id),
//! which is what the triphase post-sign step needs.

mod config;
mod text;
mod writer;

pub use config::PadesConfig;

use crate::cades;
use afirma_core::{
    Certificate, DigestAlgorithm, Error, ExtraParams, Result, SignatureAlgorithm, SignerKey,
};
use lopdf::{Dictionary, Document, Object, ObjectId};
use writer::{Body, Update};

const BYTE_RANGE_WIDTH: usize = 48;

/// Result of the pre-sign step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PadesPreSign {
    /// DER of the signed attributes to sign with PKCS#1.
    pub signed_attributes: Vec<u8>,
    /// Signing time (epoch milliseconds), the `TIME` triphase parameter.
    pub time_ms: i64,
    /// Second element of the trailer /ID, the `PID` triphase parameter.
    pub file_id: Vec<u8>,
}

struct Prepared {
    bytes: Vec<u8>,
    contents_start: usize,
    contents_end: usize,
}

impl Prepared {
    fn signed_content(&self) -> Vec<u8> {
        let mut v = self.bytes[..self.contents_start].to_vec();
        v.extend_from_slice(&self.bytes[self.contents_end..]);
        v
    }
}

fn load(pdf: &[u8]) -> Result<Document> {
    if !pdf.starts_with(b"%PDF-") {
        return Err(Error::InvalidData("Los datos no son un PDF".into()));
    }
    let doc =
        Document::load_mem(pdf).map_err(|e| Error::InvalidData(format!("PDF no valido: {e}")))?;
    if doc.trailer.has(b"Encrypt") {
        return Err(Error::UnsupportedOperation(
            "PDF protegido con contrasena".into(),
        ));
    }
    Ok(doc)
}

fn deref<'a>(doc: &'a Document, obj: &'a Object) -> Result<&'a Object> {
    match obj {
        Object::Reference(id) => doc
            .get_object(*id)
            .map_err(|e| Error::InvalidData(e.to_string())),
        o => Ok(o),
    }
}

fn root_id(doc: &Document) -> Result<ObjectId> {
    doc.trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| Error::InvalidData("PDF sin catalogo".into()))
}

/// Signature dictionaries of the document (`/FT /Sig` fields with a value).
fn signature_fields(doc: &Document) -> Vec<(String, Dictionary)> {
    let mut out = Vec::new();
    let Ok(catalog) = doc.catalog() else {
        return out;
    };
    let Ok(af) = catalog.get(b"AcroForm").and_then(|o| match o {
        Object::Reference(id) => doc.get_dictionary(*id),
        Object::Dictionary(d) => Ok(d),
        _ => Err(lopdf::Error::DictKey("AcroForm".into())),
    }) else {
        return out;
    };
    let Ok(fields) = af.get(b"Fields").and_then(|f| match f {
        Object::Reference(id) => doc.get_object(*id).and_then(Object::as_array),
        Object::Array(a) => Ok(a),
        _ => Err(lopdf::Error::DictKey("Fields".into())),
    }) else {
        return out;
    };
    let mut stack: Vec<Object> = fields.clone();
    while let Some(f) = stack.pop() {
        let Ok(Object::Dictionary(d)) = deref(doc, &f).cloned() else {
            continue;
        };
        if let Ok(Object::Array(kids)) = d.get(b"Kids").and_then(|k| deref_owned(doc, k)) {
            stack.extend(kids);
        }
        let is_sig = d
            .get(b"FT")
            .and_then(Object::as_name)
            .is_ok_and(|n| n == b"Sig");
        if !is_sig {
            continue;
        }
        let name = d
            .get(b"T")
            .ok()
            .and_then(|t| t.as_str().ok())
            .map(|b| {
                lopdf::decode_text_string(&Object::String(b.to_vec(), lopdf::StringFormat::Literal))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if let Ok(Object::Dictionary(v)) = d.get(b"V").and_then(|v| deref_owned(doc, v)) {
            out.push((name, v));
        } else {
            out.push((name, Dictionary::new()));
        }
    }
    out
}

fn deref_owned(doc: &Document, obj: &Object) -> lopdf::Result<Object> {
    match obj {
        Object::Reference(id) => doc.get_object(*id).cloned(),
        o => Ok(o.clone()),
    }
}

/// `true` when the PDF contains at least one signature that is not a document timestamp.
pub fn is_signed_pdf(pdf: &[u8]) -> bool {
    if !pdf.starts_with(b"%PDF-") || pdf.len() < 70 {
        return false;
    }
    let Ok(doc) = Document::load_mem(pdf) else {
        return false;
    };
    signature_fields(&doc).iter().any(|(_, v)| {
        v.has(b"Contents")
            && !v
                .get(b"SubFilter")
                .and_then(Object::as_name)
                .is_ok_and(|n| n == b"ETSI.RFC3161")
    })
}

/// CMS signatures embedded in the PDF, with their ByteRange-covered content.
pub fn embedded_signatures(pdf: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let doc = load(pdf)?;
    let mut out = Vec::new();
    for (_, v) in signature_fields(&doc) {
        let Ok(contents) = v.get(b"Contents").and_then(Object::as_str) else {
            continue;
        };
        let Ok(br) = v.get(b"ByteRange").and_then(Object::as_array) else {
            continue;
        };
        let nums: Vec<usize> = br
            .iter()
            .filter_map(|o| o.as_i64().ok())
            .map(|n| n as usize)
            .collect();
        if nums.len() != 4 || nums[0] + nums[1] > pdf.len() || nums[2] + nums[3] > pdf.len() {
            continue;
        }
        let mut content = pdf[nums[0]..nums[0] + nums[1]].to_vec();
        content.extend_from_slice(&pdf[nums[2]..nums[2] + nums[3]]);
        // Strip the zero padding after the DER structure.
        let der_len = crate::asn1::read_header(contents)
            .map(|(_, h, l)| h + l)
            .unwrap_or(contents.len());
        out.push((contents[..der_len.min(contents.len())].to_vec(), content));
    }
    Ok(out)
}

fn is_certified(doc: &Document) -> bool {
    doc.catalog()
        .ok()
        .and_then(|c| c.get(b"Perms").ok())
        .and_then(|p| deref(doc, p).ok())
        .and_then(|p| p.as_dict().ok())
        .is_some_and(|p| p.has(b"DocMDP"))
}

fn page_id(doc: &Document, page: i64) -> Result<ObjectId> {
    let pages = doc.get_pages();
    let n = pages.len() as i64;
    if n == 0 {
        return Err(Error::InvalidData("PDF sin paginas".into()));
    }
    let idx = if page < 0 { n + 1 + page } else { page };
    if idx < 1 || idx > n {
        return Err(Error::InvalidParameter(format!(
            "La pagina {page} no existe en el documento"
        )));
    }
    Ok(pages[&(idx as u32)])
}

fn font_name(family: u8, style: u8) -> &'static str {
    let bold = style & 1 != 0;
    let italic = style & 2 != 0;
    match (family, bold, italic) {
        (1, false, false) => "Helvetica",
        (1, true, false) => "Helvetica-Bold",
        (1, false, true) => "Helvetica-Oblique",
        (1, true, true) => "Helvetica-BoldOblique",
        (2, false, false) => "Times-Roman",
        (2, true, false) => "Times-Bold",
        (2, false, true) => "Times-Italic",
        (2, true, true) => "Times-BoldItalic",
        (3, _, _) => "Symbol",
        (4, _, _) => "ZapfDingbats",
        (_, false, false) => "Courier",
        (_, true, false) => "Courier-Bold",
        (_, false, true) => "Courier-Oblique",
        (_, true, true) => "Courier-BoldOblique",
    }
}

fn color(name: &str) -> (f32, f32, f32) {
    match name.to_ascii_lowercase().as_str() {
        "white" => (1.0, 1.0, 1.0),
        "lightgray" => (0.75, 0.75, 0.75),
        "gray" => (0.5, 0.5, 0.5),
        "darkgray" => (0.25, 0.25, 0.25),
        "red" => (1.0, 0.0, 0.0),
        "pink" => (1.0, 0.69, 0.69),
        "orange" => (1.0, 0.78, 0.0),
        "yellow" => (1.0, 1.0, 0.0),
        "green" => (0.0, 1.0, 0.0),
        "magenta" => (1.0, 0.0, 1.0),
        "cyan" => (0.0, 1.0, 1.0),
        "blue" => (0.0, 0.0, 1.0),
        _ => (0.0, 0.0, 0.0),
    }
}

fn wrap(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in text.split('\n') {
        let mut line = String::new();
        for word in raw.split(' ') {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > max_chars {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    lines
}

fn appearance_stream(v: &config::Visible, text: &str) -> Object {
    let w = v.urx - v.llx;
    let h = v.ury - v.lly;
    let size = v.font_size.max(1.0);
    let char_w = match v.font_family {
        0 => 0.6,
        2 => 0.45,
        _ => 0.5,
    } * size;
    let max_chars = ((w - 4.0) / char_w).floor().max(1.0) as usize;
    let leading = size * 1.15;
    let (r, g, b) = color(&v.font_color);
    let mut content = format!(
        "q\nBT\n/F1 {size} Tf\n{r} {g} {b} rg\n{leading} TL\n2 {} Td\n",
        h - size
    );
    for (i, line) in wrap(text, max_chars).iter().enumerate() {
        if i > 0 {
            content.push_str("T*\n");
        }
        content.push_str(&format!("{} Tj\n", text::winansi_literal(line)));
    }
    content.push_str("ET\nQ\n");
    let mut font = Dictionary::new();
    font.set("Type", Object::Name(b"Font".to_vec()));
    font.set("Subtype", Object::Name(b"Type1".to_vec()));
    font.set(
        "BaseFont",
        Object::Name(font_name(v.font_family, v.font_style).as_bytes().to_vec()),
    );
    if v.font_family != 3 && v.font_family != 4 {
        font.set("Encoding", Object::Name(b"WinAnsiEncoding".to_vec()));
    }
    let mut fonts = Dictionary::new();
    fonts.set("F1", Object::Dictionary(font));
    let mut res = Dictionary::new();
    res.set("Font", Object::Dictionary(fonts));
    let mut d = Dictionary::new();
    d.set("Type", Object::Name(b"XObject".to_vec()));
    d.set("Subtype", Object::Name(b"Form".to_vec()));
    d.set(
        "BBox",
        Object::Array(vec![0.into(), 0.into(), Object::Real(w), Object::Real(h)]),
    );
    d.set("Resources", Object::Dictionary(res));
    Object::Stream(lopdf::Stream::new(d, content.into_bytes()))
}

fn next_field_name(existing: &[(String, Dictionary)]) -> String {
    let mut n = 1;
    loop {
        let name = format!("Signature{n}");
        if !existing.iter().any(|(e, _)| *e == name) {
            return name;
        }
        n += 1;
    }
}

fn sig_dictionary(
    cfg: &PadesConfig,
    cert: &Certificate,
    time: time::OffsetDateTime,
) -> (Vec<u8>, usize, usize) {
    let mut s = String::from("<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/");
    s.push_str(&cfg.sub_filter);
    s.push_str("/M");
    s.push_str(&text::pdf_text_string(&text::pdf_date(time)));
    if let Some(cn) = cert.subject_cn() {
        s.push_str("/Name");
        s.push_str(&text::pdf_text_string(&cn));
    }
    if let Some(r) = &cfg.reason {
        s.push_str("/Reason");
        s.push_str(&text::pdf_text_string(r));
    }
    if let Some(l) = &cfg.location {
        s.push_str("/Location");
        s.push_str(&text::pdf_text_string(l));
    }
    if let Some(c) = &cfg.contact {
        s.push_str("/ContactInfo");
        s.push_str(&text::pdf_text_string(c));
    }
    s.push_str("/ByteRange[");
    let br_at = s.len();
    s.push_str(&" ".repeat(BYTE_RANGE_WIDTH));
    s.push_str("]/Contents");
    let contents_at = s.len();
    s.push('<');
    s.push_str(&"0".repeat(cfg.reserved_size * 2));
    s.push_str(">>>");
    (s.into_bytes(), br_at, contents_at)
}

fn prepare(
    pdf: &[u8],
    cfg: &PadesConfig,
    cert: &Certificate,
    time: time::OffsetDateTime,
    file_id: &[u8],
) -> Result<Prepared> {
    let doc = load(pdf)?;
    if is_certified(&doc) && !cfg.allow_signing_certified {
        return Err(Error::UnsupportedOperation(
            "No se permite la firma o cofirma de PDF certificados".into(),
        ));
    }
    let existing = signature_fields(&doc);
    let field_name = cfg
        .field_name
        .clone()
        .unwrap_or_else(|| next_field_name(&existing));
    let start_id = doc.max_id.max(doc.reference_table.size.saturating_sub(1)) + 1;
    let mut next = start_id;
    let mut alloc = || {
        let id = (next, 0u16);
        next += 1;
        id
    };
    let sig_id = alloc();
    let widget_id = alloc();
    let ap_id = cfg.visible.as_ref().map(|_| alloc());

    let page = page_id(&doc, cfg.visible.as_ref().map_or(1, |v| v.page))?;
    let mut objects: Vec<(ObjectId, Body)> = Vec::new();

    // Signature dictionary (raw, with placeholders).
    let (sig_body, br_at, contents_at) = sig_dictionary(cfg, cert, time);
    objects.push((sig_id, Body::Raw(sig_body)));

    // Widget annotation / signature field.
    let mut widget = Dictionary::new();
    widget.set("Type", Object::Name(b"Annot".to_vec()));
    widget.set("Subtype", Object::Name(b"Widget".to_vec()));
    widget.set("FT", Object::Name(b"Sig".to_vec()));
    widget.set("T", Object::string_literal(field_name.clone()));
    widget.set("V", Object::Reference(sig_id));
    widget.set("F", Object::Integer(132));
    widget.set("P", Object::Reference(page));
    let rect = cfg
        .visible
        .as_ref()
        .map_or([0.0; 4], |v| [v.llx, v.lly, v.urx, v.ury]);
    widget.set(
        "Rect",
        Object::Array(rect.iter().map(|f| Object::Real(*f)).collect()),
    );
    if let (Some(v), Some(ap)) = (&cfg.visible, ap_id) {
        let txt = text::expand_template(
            &v.text,
            &text::TemplateValues {
                cert,
                time,
                reason: cfg.reason.as_deref(),
                location: cfg.location.as_deref(),
                contact: cfg.contact.as_deref(),
            },
        );
        objects.push((ap, Body::Object(appearance_stream(v, &txt))));
        let mut apd = Dictionary::new();
        apd.set("N", Object::Reference(ap));
        widget.set("AP", Object::Dictionary(apd));
    }
    objects.push((widget_id, Body::Object(Object::Dictionary(widget))));

    // Page /Annots.
    let mut page_dict = doc
        .get_dictionary(page)
        .map_err(|e| Error::InvalidData(e.to_string()))?
        .clone();
    match page_dict.get(b"Annots").cloned() {
        Ok(Object::Reference(arr_id)) => {
            let mut arr = doc
                .get_object(arr_id)
                .and_then(Object::as_array)
                .map_err(|e| Error::InvalidData(e.to_string()))?
                .clone();
            arr.push(Object::Reference(widget_id));
            objects.push((arr_id, Body::Object(Object::Array(arr))));
        }
        Ok(Object::Array(mut arr)) => {
            arr.push(Object::Reference(widget_id));
            page_dict.set("Annots", Object::Array(arr));
            objects.push((page, Body::Object(Object::Dictionary(page_dict))));
        }
        _ => {
            page_dict.set("Annots", Object::Array(vec![Object::Reference(widget_id)]));
            objects.push((page, Body::Object(Object::Dictionary(page_dict))));
        }
    }

    // AcroForm.
    let root = root_id(&doc)?;
    let mut catalog = doc
        .get_dictionary(root)
        .map_err(|e| Error::InvalidData(e.to_string()))?
        .clone();
    let add_field = |af: &mut Dictionary, objects: &mut Vec<(ObjectId, Body)>| -> Result<()> {
        match af.get(b"Fields").cloned() {
            Ok(Object::Reference(fid)) => {
                let mut arr = doc
                    .get_object(fid)
                    .and_then(Object::as_array)
                    .map_err(|e| Error::InvalidData(e.to_string()))?
                    .clone();
                arr.push(Object::Reference(widget_id));
                objects.push((fid, Body::Object(Object::Array(arr))));
            }
            Ok(Object::Array(mut arr)) => {
                arr.push(Object::Reference(widget_id));
                af.set("Fields", Object::Array(arr));
            }
            _ => af.set("Fields", Object::Array(vec![Object::Reference(widget_id)])),
        }
        af.set("SigFlags", Object::Integer(3));
        Ok(())
    };
    match catalog.get(b"AcroForm").cloned() {
        Ok(Object::Reference(af_id)) => {
            let mut af = doc
                .get_dictionary(af_id)
                .map_err(|e| Error::InvalidData(e.to_string()))?
                .clone();
            add_field(&mut af, &mut objects)?;
            objects.push((af_id, Body::Object(Object::Dictionary(af))));
        }
        Ok(Object::Dictionary(mut af)) => {
            add_field(&mut af, &mut objects)?;
            catalog.set("AcroForm", Object::Dictionary(af));
            objects.push((root, Body::Object(Object::Dictionary(catalog))));
        }
        _ => {
            let af_id = alloc();
            let mut af = Dictionary::new();
            add_field(&mut af, &mut objects)?;
            objects.push((af_id, Body::Object(Object::Dictionary(af))));
            catalog.set("AcroForm", Object::Reference(af_id));
            objects.push((root, Body::Object(Object::Dictionary(catalog))));
        }
    }
    // The page may be the catalog's page in edge cases; keep the last version of each id.
    let mut dedup: Vec<(ObjectId, Body)> = Vec::new();
    for (id, b) in objects {
        dedup.retain(|(i, _)| *i != id);
        dedup.push((id, b));
    }

    let id0 = doc
        .trailer
        .get(b"ID")
        .and_then(Object::as_array)
        .ok()
        .and_then(|a| a.first())
        .and_then(|o| o.as_str().ok())
        .map(<[u8]>::to_vec)
        .unwrap_or_else(|| file_id.to_vec());

    let update = Update { objects: dedup };
    let free = next;
    let written = writer::write_update(pdf, &doc, &update, (&id0, file_id), free)?;
    let mut bytes = written.bytes;

    // Locate the signature dictionary in the output and patch the ByteRange.
    let marker = format!("{} {} obj\n<</Type/Sig", sig_id.0, sig_id.1);
    let obj_start = find(&bytes, marker.as_bytes(), pdf.len())
        .ok_or_else(|| Error::Encoding("no se encuentra el diccionario de firma".into()))?
        + format!("{} {} obj\n", sig_id.0, sig_id.1).len();
    let contents_start = obj_start + contents_at;
    let contents_end = contents_start + cfg.reserved_size * 2 + 2;
    let br = format!(
        "0 {} {} {}",
        contents_start,
        contents_end,
        bytes.len() - contents_end
    );
    if br.len() > BYTE_RANGE_WIDTH {
        return Err(Error::Encoding("ByteRange demasiado grande".into()));
    }
    let br_pos = obj_start + br_at;
    bytes[br_pos..br_pos + br.len()].copy_from_slice(br.as_bytes());
    Ok(Prepared {
        bytes,
        contents_start,
        contents_end,
    })
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn time_from_ms(ms: i64) -> Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_err(|e| Error::InvalidParameter(e.to_string()))
}

fn default_file_id(pdf: &[u8], time_ms: i64) -> Vec<u8> {
    let mut seed = pdf[..pdf.len().min(4096)].to_vec();
    seed.extend_from_slice(&time_ms.to_be_bytes());
    DigestAlgorithm::Sha256.digest(&seed)[..16].to_vec()
}

fn sign_time(params: &ExtraParams) -> Result<i64> {
    // `signTime` = yyyy:MM:dd:HH:mm:ss (interpreted as UTC).
    if let Some(v) = params.get_trimmed("signTime") {
        let parts: Vec<i64> = v.split(':').filter_map(|p| p.parse().ok()).collect();
        if parts.len() == 6 {
            let date = time::Date::from_calendar_date(
                parts[0] as i32,
                time::Month::try_from(parts[1] as u8)
                    .map_err(|e| Error::InvalidParameter(e.to_string()))?,
                parts[2] as u8,
            )
            .map_err(|e| Error::InvalidParameter(e.to_string()))?;
            let t = date
                .with_hms(parts[3] as u8, parts[4] as u8, parts[5] as u8)
                .map_err(|e| Error::InvalidParameter(e.to_string()))?
                .assume_utc();
            return Ok((t.unix_timestamp_nanos() / 1_000_000) as i64);
        }
    }
    let now = time::OffsetDateTime::now_utc();
    // Whole seconds: the PDF date has second precision.
    Ok(now.unix_timestamp() * 1000)
}

pub fn presign(
    pdf: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    time_ms: Option<i64>,
) -> Result<PadesPreSign> {
    let cfg = PadesConfig::from_params(params)?;
    let time_ms = match time_ms {
        Some(t) => t,
        None => sign_time(params)?,
    };
    let file_id = default_file_id(pdf, time_ms);
    let prepared = prepare(pdf, &cfg, &chain[0], time_from_ms(time_ms)?, &file_id)?;
    let md = algo.digest.digest(&prepared.signed_content());
    let signed_attributes =
        cades::embedded_signed_attributes(&chain[0], algo.digest, &md, &cfg.cms_params)?;
    Ok(PadesPreSign {
        signed_attributes,
        time_ms,
        file_id,
    })
}

pub fn postsign(
    pdf: &[u8],
    chain: &[Certificate],
    algo: SignatureAlgorithm,
    params: &ExtraParams,
    pre: &PadesPreSign,
    pkcs1: &[u8],
) -> Result<Vec<u8>> {
    let cfg = PadesConfig::from_params(params)?;
    let mut prepared = prepare(
        pdf,
        &cfg,
        &chain[0],
        time_from_ms(pre.time_ms)?,
        &pre.file_id,
    )?;
    let md = algo.digest.digest(&prepared.signed_content());
    // The signed attributes must cover this exact revision.
    let expected = cades::embedded_signed_attributes(&chain[0], algo.digest, &md, &cfg.cms_params)?;
    if expected != pre.signed_attributes {
        return Err(Error::InvalidSignature(
            "La prefirma no corresponde con el PDF a firmar".into(),
        ));
    }
    let cms =
        cades::assemble_detached(chain, algo, &pre.signed_attributes, pkcs1, &cfg.cms_params)?;
    if cms.len() > cfg.reserved_size {
        return Err(Error::InvalidParameter(format!(
            "La firma ({} octetos) no cabe en el espacio reservado ({}); aumente signReservedSize",
            cms.len(),
            cfg.reserved_size
        )));
    }
    let hex: String = cms.iter().map(|b| format!("{b:02x}")).collect();
    let start = prepared.contents_start + 1;
    prepared.bytes[start..start + hex.len()].copy_from_slice(hex.as_bytes());
    Ok(prepared.bytes)
}

pub fn sign(
    pdf: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    let algo = algo.with_key(key.key_algorithm()?);
    let chain = key.certificate_chain();
    let pre = presign(pdf, chain, algo, params, None)?;
    let pk1 = key.sign(algo.digest, &pre.signed_attributes)?;
    postsign(pdf, chain, algo, params, &pre, &pk1)
}

/// PAdES cosign is a new signature on the signed PDF (like the original).
pub fn cosign(
    pdf: &[u8],
    key: &dyn SignerKey,
    algo: SignatureAlgorithm,
    params: &ExtraParams,
) -> Result<Vec<u8>> {
    sign(pdf, key, algo, params)
}
