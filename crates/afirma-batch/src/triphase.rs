//! `TriphaseData`: the session exchanged between triphase clients and servers.
//!
//! XML form (single operations, `SignatureService`) and JSON form (batches) are written exactly
//! like `es.gob.afirma.core.signers.TriphaseData` / `TriphaseDataParser`.

use afirma_core::{Error, Result};
use serde_json::{json, Map, Value};

pub const PRE: &str = "PRE";
pub const PK1: &str = "PK1";
pub const NEED_PRE: &str = "NEED_PRE";
pub const NEED_DATA: &str = "NEED_DATA";
pub const HMAC: &str = "HMAC";
pub const CACHE_ID: &str = "CACHE_ID";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriSign {
    pub id: Option<String>,
    pub signid: Option<String>,
    /// Ordered parameters.
    pub params: Vec<(String, String)>,
}

impl TriSign {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: Some(id.into()),
            signid: None,
            params: Vec::new(),
        }
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    pub fn set(&mut self, k: &str, v: impl Into<String>) {
        let v = v.into();
        match self.params.iter_mut().find(|(n, _)| n == k) {
            Some(p) => p.1 = v,
            None => self.params.push((k.to_string(), v)),
        }
    }

    pub fn remove(&mut self, k: &str) {
        self.params.retain(|(n, _)| n != k);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriphaseData {
    pub format: Option<String>,
    pub signs: Vec<TriSign>,
}

impl TriphaseData {
    /// XML with the exact layout of `TriphaseData.toString()`.
    pub fn to_xml(&self) -> String {
        let mut s = String::from("<xml>\n <firmas");
        if let Some(f) = &self.format {
            s.push_str(&format!(" format=\"{f}\""));
        }
        s.push_str(">\n");
        for t in &self.signs {
            s.push_str("  <firma");
            if let Some(id) = &t.id {
                s.push_str(&format!(" Id=\"{id}\""));
            }
            if let Some(sid) = &t.signid {
                s.push_str(&format!(" signid=\"{sid}\""));
            }
            s.push_str(">\n");
            for (k, v) in &t.params {
                s.push_str(&format!("   <param n=\"{k}\">{v}</param>\n"));
            }
            s.push_str("  </firma>\n");
        }
        s.push_str(" </firmas>\n</xml>");
        s
    }

    pub fn from_xml(xml: &[u8]) -> Result<Self> {
        let doc = afirma_signers::xml::Document::parse(xml)?;
        let firmas = doc
            .element_children(doc.root)
            .next()
            .filter(|&f| doc.name(f) == Some("firmas"))
            .ok_or_else(|| Error::InvalidData("No se ha encontrado el nodo 'firmas'".into()))?;
        let mut td = TriphaseData {
            format: doc.attr(firmas, "format").map(str::to_string),
            signs: Vec::new(),
        };
        for f in doc
            .element_children(firmas)
            .filter(|&f| doc.name(f) == Some("firma"))
        {
            let mut t = TriSign {
                id: doc.attr(f, "Id").map(str::to_string),
                signid: doc.attr(f, "signid").map(str::to_string),
                params: Vec::new(),
            };
            for p in doc
                .element_children(f)
                .filter(|&p| doc.name(p) == Some("param"))
            {
                if let Some(n) = doc.attr(p, "n") {
                    t.params
                        .push((n.to_string(), doc.text_content(p).trim().to_string()));
                }
            }
            td.signs.push(t);
        }
        Ok(td)
    }

    fn sign_info_json(t: &TriSign) -> Value {
        let mut o = Map::new();
        o.insert("id".into(), json!(t.id.clone().unwrap_or_default()));
        if let Some(s) = &t.signid {
            o.insert("signid".into(), json!(s));
        }
        let params: Map<String, Value> = t
            .params
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        o.insert("params".into(), Value::Object(params));
        Value::Object(o)
    }

    /// `{"format":..., "signinfo":[...]}` (one sign of a batch `td`).
    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        if let Some(f) = &self.format {
            o.insert("format".into(), json!(f));
        }
        o.insert(
            "signinfo".into(),
            Value::Array(self.signs.iter().map(Self::sign_info_json).collect()),
        );
        Value::Object(o)
    }

    /// Accepts both `{"signinfo":[...]}` and `{"signs":[{"signinfo":[...]}]}`.
    pub fn from_json(v: &Value) -> Result<Self> {
        let bad = || Error::InvalidData("JSON de datos trifasicos no valido".into());
        let format = v.get("format").and_then(Value::as_str).map(str::to_string);
        let mut infos: Vec<&Value> = Vec::new();
        if let Some(signs) = v.get("signs").and_then(Value::as_array) {
            for s in signs {
                infos.extend(
                    s.get("signinfo")
                        .and_then(Value::as_array)
                        .ok_or_else(bad)?
                        .iter(),
                );
            }
        } else {
            infos.extend(
                v.get("signinfo")
                    .and_then(Value::as_array)
                    .ok_or_else(bad)?
                    .iter(),
            );
        }
        let mut td = TriphaseData {
            format,
            signs: Vec::new(),
        };
        for i in infos {
            let id = i
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(bad)?
                .to_string();
            let signid = i.get("signid").and_then(Value::as_str).map(str::to_string);
            let params = i
                .get("params")
                .and_then(Value::as_object)
                .ok_or_else(bad)?
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string()),
                    )
                })
                .collect();
            td.signs.push(TriSign {
                id: Some(id),
                signid,
                params,
            });
        }
        Ok(td)
    }

    /// TriSigns belonging to a batch sign (`Id` or `signid` equal to it).
    pub fn for_sign(&self, id: &str) -> Vec<TriSign> {
        self.signs
            .iter()
            .filter(|t| t.id.as_deref() == Some(id) || t.signid.as_deref() == Some(id))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_layout_and_roundtrip() {
        let mut t = TriSign::new("abc");
        t.set(PRE, "MTIz");
        t.set(NEED_PRE, "true");
        let td = TriphaseData {
            format: Some("CAdES".into()),
            signs: vec![t],
        };
        let xml = td.to_xml();
        assert_eq!(
            xml,
            "<xml>\n <firmas format=\"CAdES\">\n  <firma Id=\"abc\">\n   <param n=\"PRE\">MTIz</param>\n   <param n=\"NEED_PRE\">true</param>\n  </firma>\n </firmas>\n</xml>"
        );
        assert_eq!(TriphaseData::from_xml(xml.as_bytes()).unwrap(), td);
        assert_eq!(TriphaseData::from_json(&td.to_json()).unwrap(), td);
    }
}
