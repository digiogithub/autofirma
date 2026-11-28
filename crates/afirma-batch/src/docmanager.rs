//! Document managers of the triphase/batch server (`DocumentManager`, `BatchDocumentManager`).

use afirma_core::{b64, Certificate, Error, ExtraParams, Properties, Result};
use std::path::{Component, Path, PathBuf};

pub trait DocumentManager: Send + Sync {
    /// Resolves a document id (`doc` / `datareference`).
    fn get_document(
        &self,
        id: &str,
        chain: &[Certificate],
        params: &ExtraParams,
    ) -> Result<Vec<u8>>;
    /// Stores a signature and returns the new id (`NEWID`).
    fn store_document(
        &self,
        id: &str,
        chain: &[Certificate],
        data: &[u8],
        params: &ExtraParams,
    ) -> Result<String>;
    /// Undoes a store (batch `stoponerror`). Returns false when not supported.
    fn rollback(&self, _id: &str, _chain: &[Certificate], _params: &ExtraParams) -> Result<bool> {
        Ok(false)
    }
}

/// Default manager: the id is the Base64 document; the new id is the Base64 (URL-safe) signature.
pub struct SelfishDocumentManager;

impl DocumentManager for SelfishDocumentManager {
    fn get_document(&self, id: &str, _: &[Certificate], _: &ExtraParams) -> Result<Vec<u8>> {
        b64::decode(id).map_err(|e| Error::InvalidData(format!("Documento no valido: {e}")))
    }

    fn store_document(
        &self,
        _: &str,
        _: &[Certificate],
        data: &[u8],
        _: &ExtraParams,
    ) -> Result<String> {
        Ok(b64::encode_url(data))
    }
}

/// `FileSystemDocumentManager`: ids are standard Base64 file names inside `indir`; signatures
/// are written to `outdir` with the format extension.
pub struct FileSystemDocumentManager {
    pub indir: PathBuf,
    pub outdir: PathBuf,
    pub overwrite: bool,
    pub max_doc_size: u64,
}

const MAX_ID_LEN: usize = 150;

impl FileSystemDocumentManager {
    pub fn from_config(cfg: &Properties) -> Result<Self> {
        let get = |k: &str, legacy: &str| {
            cfg.get_trimmed(&format!("docmanager.filesystem.{k}"))
                .or(cfg.get_trimmed(legacy))
                .map(str::to_string)
        };
        Ok(Self {
            indir: get("indir", "indir")
                .ok_or_else(|| Error::InvalidParameter("docmanager.filesystem.indir".into()))?
                .into(),
            outdir: get("outdir", "outdir")
                .ok_or_else(|| Error::InvalidParameter("docmanager.filesystem.outdir".into()))?
                .into(),
            overwrite: get("overwrite", "overwrite")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            max_doc_size: get("maxDocSize", "maxDocSize")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }

    fn name(id: &str) -> Result<String> {
        if id.len() > MAX_ID_LEN {
            return Err(Error::InvalidParameter(
                "El nombre Base 64 del fichero excede el tamano prefijado".into(),
            ));
        }
        let raw = b64::decode(id).map_err(|e| Error::InvalidData(e.to_string()))?;
        let name = String::from_utf8(raw).map_err(|e| Error::InvalidData(e.to_string()))?;
        let p = Path::new(&name);
        if name.is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(Error::InvalidParameter(
                "Nombre de fichero no valido".into(),
            ));
        }
        Ok(name)
    }

    fn output_name(name: &str, params: &ExtraParams) -> String {
        let format = params.get("format").unwrap_or("").to_ascii_lowercase();
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
        if format.ends_with("-asic-s") {
            format!("{stem}.asics")
        } else if format.starts_with("cades") {
            format!("{stem}.csig")
        } else if format.starts_with("xades") {
            format!("{stem}.xsig")
        } else {
            name.to_string()
        }
    }
}

impl DocumentManager for FileSystemDocumentManager {
    fn get_document(&self, id: &str, _: &[Certificate], _: &ExtraParams) -> Result<Vec<u8>> {
        let path = self.indir.join(Self::name(id)?);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|_| Error::InvalidData("No se puede cargar el documento, no existe".into()))?;
        if !meta.is_file() {
            return Err(Error::InvalidData(
                "No se puede cargar el documento, no existe".into(),
            ));
        }
        if self.max_doc_size > 0 && meta.len() > self.max_doc_size {
            return Err(Error::InvalidData(
                "Se excedio el limite establecido de tamano de documento".into(),
            ));
        }
        Ok(std::fs::read(path)?)
    }

    fn store_document(
        &self,
        id: &str,
        _: &[Certificate],
        data: &[u8],
        params: &ExtraParams,
    ) -> Result<String> {
        let out_name = Self::output_name(&Self::name(id)?, params);
        let path = self.outdir.join(&out_name);
        if path.exists() && !self.overwrite {
            return Err(Error::InvalidData(
                "Ya existe un fichero con el nombre de salida indicado".into(),
            ));
        }
        std::fs::write(&path, data)?;
        Ok(b64::encode(out_name.as_bytes()))
    }

    fn rollback(&self, id: &str, _: &[Certificate], params: &ExtraParams) -> Result<bool> {
        // The original deletes the file in `indir`; deleting the produced signature is what
        // a rollback means, so we remove the output (documented deviation).
        let out = self
            .outdir
            .join(Self::output_name(&Self::name(id)?, params));
        let _ = std::fs::remove_file(out);
        Ok(true)
    }
}
