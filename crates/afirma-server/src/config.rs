//! Configuration: `tps_config.properties` (triphase/batch) and
//! `intermediate_config.properties` (storage/retrieve), read from the directory given by
//! `--config-dir`, `AFIRMA_CONFIG_PATH` or the Java-style `CLIENTEAFIRMA_CONFIG_PATH`.
//! Every key can be overridden with an environment variable `AFIRMA_<KEY>` (dots and dashes
//! become underscores, upper case), handy in Docker.

use afirma_batch::docmanager::{
    DocumentManager, FileSystemDocumentManager, SelfishDocumentManager,
};
use afirma_core::Properties;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub struct Config {
    pub allow_origin: String,
    pub docs: Arc<dyn DocumentManager>,
    pub verification_key: Option<String>,
    pub concurrent: bool,
    pub concurrent_max_signs: usize,
    pub limits: afirma_batch::batch::Limits,
    pub storage_dir: PathBuf,
    pub storage_exp: Duration,
    pub storage_max_size: usize,
    pub debug: bool,
}

fn load(dir: Option<&Path>, name: &str) -> Properties {
    dir.and_then(|d| std::fs::read_to_string(d.join(name)).ok())
        .map(|t| Properties::parse(&t))
        .unwrap_or_default()
}

fn env_key(k: &str) -> String {
    format!("AFIRMA_{}", k.replace(['.', '-'], "_").to_ascii_uppercase())
}

fn get(p: &Properties, k: &str) -> Option<String> {
    std::env::var(env_key(k))
        .ok()
        .or_else(|| p.get_trimmed(k).map(str::to_string))
        .map(expand)
}

/// `${name}` placeholders resolved from the environment (system properties in the original).
fn expand(v: String) -> String {
    let mut out = v;
    while let Some(s) = out.find("${") {
        let Some(e) = out[s..].find('}') else { break };
        let name = &out[s + 2..s + e];
        let val = std::env::var(name).unwrap_or_default();
        out.replace_range(s..s + e + 1, &val);
    }
    out
}

impl Config {
    pub fn load(dir: Option<&Path>) -> Result<Self, String> {
        let tps = load(dir, "tps_config.properties");
        let inter = load(dir, "intermediate_config.properties");
        let manager = get(&tps, "document.manager").unwrap_or_else(|| "selfish".into());
        let docs: Arc<dyn DocumentManager> = if manager.to_ascii_lowercase().contains("filesystem")
        {
            let mut p = tps.clone();
            for k in [
                "docmanager.filesystem.indir",
                "docmanager.filesystem.outdir",
                "docmanager.filesystem.overwrite",
                "docmanager.filesystem.maxDocSize",
            ] {
                if let Some(v) = get(&tps, k) {
                    p.set(k, v);
                }
            }
            Arc::new(FileSystemDocumentManager::from_config(&p).map_err(|e| e.to_string())?)
        } else if manager.to_ascii_lowercase().contains("selfish") {
            Arc::new(SelfishDocumentManager)
        } else {
            return Err(format!("Gestor de documentos no soportado: {manager}"));
        };
        let num =
            |p: &Properties, k: &str, d: u64| get(p, k).and_then(|v| v.parse().ok()).unwrap_or(d);
        let storage_dir = get(&inter, "tmpDir")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        Ok(Self {
            allow_origin: get(&tps, "Access-Control-Allow-Origin").unwrap_or_else(|| "*".into()),
            docs,
            verification_key: get(&tps, "verification.key").filter(|k| !k.is_empty()),
            concurrent: get(&tps, "concurrent.enable")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            concurrent_max_signs: num(&tps, "concurrent.maxsigns", 10) as usize,
            limits: afirma_batch::batch::Limits {
                max_size: num(&tps, "batch.maxSize", 0) as usize,
                max_documents: num(&tps, "batch.maxDocuments", 0) as usize,
                max_reference_size: num(&tps, "batch.maxReferenceSize", 0) as usize,
            },
            storage_dir,
            storage_exp: Duration::from_millis(num(&inter, "expTime", 60_000)),
            storage_max_size: num(&inter, "maxFileSize", 0) as usize,
            debug: get(&inter, "debug").is_some_and(|v| v.eq_ignore_ascii_case("true")),
        })
    }
}
