//! Incremental update writer: appends the signature objects to the original PDF bytes.

use afirma_core::{Error, Result};
use lopdf::{Dictionary, Document, Object, ObjectId};

/// An object to append: either serialized by lopdf or provided as raw body text.
pub enum Body {
    Object(Object),
    Raw(Vec<u8>),
}

pub struct Update {
    pub objects: Vec<(ObjectId, Body)>,
}

/// Result of serialising an update.
pub struct Written {
    pub bytes: Vec<u8>,
}

fn serialize(obj: &Object) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    lopdf::Writer::write_object(&mut v, obj).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok(v)
}

/// Offset of the last `startxref` value.
pub fn last_startxref(pdf: &[u8]) -> Result<usize> {
    let tail_start = pdf.len().saturating_sub(2048);
    let tail = &pdf[tail_start..];
    let pos = tail
        .windows(9)
        .rposition(|w| w == b"startxref")
        .ok_or_else(|| Error::InvalidData("PDF sin startxref".into()))?;
    let rest = &tail[pos + 9..];
    let digits: String = rest
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .take_while(|b| b.is_ascii_digit())
        .map(|b| *b as char)
        .collect();
    digits
        .parse()
        .map_err(|_| Error::InvalidData("startxref invalido".into()))
}

/// Whether the last cross-reference section is a stream (PDF 1.5+).
pub fn last_xref_is_stream(pdf: &[u8], startxref: usize) -> bool {
    pdf.get(startxref..startxref + 4)
        .is_some_and(|w| w != b"xref")
}

/// Appends `update` to `original` with a cross-reference section of the same kind and a
/// trailer pointing back to the previous one.
pub fn write_update(
    original: &[u8],
    doc: &Document,
    update: &Update,
    trailer_id: (&[u8], &[u8]),
    next_free_id: u32,
) -> Result<Written> {
    let startxref = last_startxref(original)?;
    let use_stream = last_xref_is_stream(original, startxref);
    let mut out = original.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut offsets: Vec<(u32, u16, usize)> = Vec::new();
    for (id, body) in &update.objects {
        offsets.push((id.0, id.1, out.len()));
        out.extend_from_slice(format!("{} {} obj\n", id.0, id.1).as_bytes());
        match body {
            Body::Object(o) => out.extend(serialize(o)?),
            Body::Raw(r) => out.extend_from_slice(r),
        }
        out.extend_from_slice(b"\nendobj\n");
    }

    let mut trailer = Dictionary::new();
    let root = doc
        .trailer
        .get(b"Root")
        .map_err(|_| Error::InvalidData("PDF sin /Root".into()))?;
    trailer.set("Root", root.clone());
    if let Ok(info) = doc.trailer.get(b"Info") {
        trailer.set("Info", info.clone());
    }
    trailer.set(
        "ID",
        Object::Array(vec![
            Object::String(trailer_id.0.to_vec(), lopdf::StringFormat::Hexadecimal),
            Object::String(trailer_id.1.to_vec(), lopdf::StringFormat::Hexadecimal),
        ]),
    );
    trailer.set("Prev", Object::Integer(startxref as i64));

    if use_stream {
        let xref_id = next_free_id;
        let xref_offset = out.len();
        offsets.push((xref_id, 0, xref_offset));
        offsets.sort();
        let mut index = Vec::new();
        let mut data = Vec::new();
        for (num, gen, off) in &offsets {
            index.push(Object::Integer(i64::from(*num)));
            index.push(Object::Integer(1));
            data.push(1u8);
            data.extend_from_slice(&(*off as u32).to_be_bytes());
            data.extend_from_slice(&gen.to_be_bytes());
        }
        trailer.set("Type", Object::Name(b"XRef".to_vec()));
        trailer.set("Size", Object::Integer(i64::from(xref_id + 1)));
        trailer.set("Index", Object::Array(index));
        trailer.set(
            "W",
            Object::Array(vec![
                Object::Integer(1),
                Object::Integer(4),
                Object::Integer(2),
            ]),
        );
        trailer.set("Length", Object::Integer(data.len() as i64));
        out.extend_from_slice(format!("{xref_id} 0 obj\n").as_bytes());
        out.extend(serialize(&Object::Dictionary(trailer))?);
        out.extend_from_slice(b"\nstream\n");
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\nendstream\nendobj\n");
        out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
    } else {
        offsets.sort();
        let xref_offset = out.len();
        out.extend_from_slice(b"xref\n");
        // Group consecutive object numbers into subsections.
        let mut i = 0;
        while i < offsets.len() {
            let mut j = i;
            while j + 1 < offsets.len() && offsets[j + 1].0 == offsets[j].0 + 1 {
                j += 1;
            }
            out.extend_from_slice(format!("{} {}\n", offsets[i].0, j - i + 1).as_bytes());
            for (_, gen, off) in &offsets[i..=j] {
                out.extend_from_slice(format!("{off:010} {gen:05} n\r\n").as_bytes());
            }
            i = j + 1;
        }
        trailer.set("Size", Object::Integer(i64::from(next_free_id)));
        out.extend_from_slice(b"trailer\n");
        out.extend(serialize(&Object::Dictionary(trailer))?);
        out.extend_from_slice(format!("\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
    }
    Ok(Written { bytes: out })
}
