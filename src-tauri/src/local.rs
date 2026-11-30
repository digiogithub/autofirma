//! Commands of the main window: sign local files.

use crate::stores::DesktopStores;
use crate::ui::DesktopUi;
use afirma_core::{ExtraParams, Properties, SignatureAlgorithm};
use afirma_keystore::system::StoreKind;
use afirma_protocol::dispatcher::{Interaction, KeyStoreProvider};
use afirma_signers::{format as ops, SignFormat};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri_plugin_dialog::DialogExt;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignRequest {
    pub files: Vec<String>,
    /// `auto`, `cades`, `pades`, `xades`, `facturae`.
    pub format: String,
    pub algorithm: String,
    /// `system`, `pkcs12`, `pkcs11`.
    pub store: String,
    pub store_path: Option<String>,
    /// Extra parameters as Java properties text.
    pub params: Option<String>,
    pub output_dir: Option<String>,
}

/// Output name like the original: PAdES `<stem>_signed.pdf`, others `<name>.<csig|xsig>`.
pub fn signed_name(input: &Path, format: SignFormat) -> PathBuf {
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let out = match format {
        SignFormat::Pades => {
            let stem = name
                .strip_suffix(".pdf")
                .or_else(|| name.strip_suffix(".PDF"))
                .unwrap_or(&name);
            format!("{stem}_signed.pdf")
        }
        f => format!("{name}.{}", f.signed_extension()),
    };
    input.with_file_name(out)
}

// Synchronous commands run on the main thread, where a blocking file dialog deadlocks the
// GTK/AppKit event loop it needs: pick on a blocking worker instead.
#[tauri::command]
pub async fn pick_files(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_directory(crate::install::home())
            .blocking_pick_files()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| p.into_path().ok())
            .map(|p| p.display().to_string())
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn pick_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_directory(crate::install::home())
            .blocking_pick_file()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.display().to_string())
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sign_files(
    req: SignRequest,
    ui: tauri::State<'_, Arc<DesktopUi>>,
) -> Result<Value, String> {
    let ui = ui.inner().clone();
    tauri::async_runtime::spawn_blocking(move || sign_files_blocking(req, ui))
        .await
        .map_err(|e| e.to_string())?
}

fn sign_files_blocking(req: SignRequest, ui: Arc<DesktopUi>) -> Result<Value, String> {
    let kind = match req.store.as_str() {
        "pkcs12" => StoreKind::Pkcs12(
            req.store_path
                .clone()
                .ok_or("Indique el fichero PKCS#12")?
                .into(),
        ),
        "pkcs11" => StoreKind::Pkcs11(
            req.store_path
                .clone()
                .ok_or("Indique la biblioteca PKCS#11")?
                .into(),
        ),
        _ => StoreKind::os_default(),
    };
    let stores = DesktopStores {
        ui: ui.clone(),
        default: Some(kind),
    };
    let store = stores.open(None, None).map_err(|e| e.to_string())?;
    let params: ExtraParams = req
        .params
        .as_deref()
        .map(Properties::parse)
        .unwrap_or_default();
    let filter = afirma_core::filters::CertFilter::from_params(&params);
    let entries: Vec<_> = store
        .entries()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|e| filter.matches(e.certificate()))
        .collect();
    if entries.is_empty() {
        return Err("No hay ningun certificado valido en el almacen".into());
    }
    let entry = ui
        .select_certificate(&entries, true)
        .map_err(|e| e.to_string())?;
    let algo = SignatureAlgorithm::parse(&req.algorithm).map_err(|e| e.to_string())?;
    let mut results = Vec::new();
    for f in &req.files {
        let path = PathBuf::from(f);
        let r = (|| -> Result<PathBuf, String> {
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            let format = if req.format == "auto" {
                SignFormat::auto_for_data(&data)
            } else {
                SignFormat::parse(&req.format).map_err(|e| e.to_string())?
            };
            let sig = ops::sign(format, &data, entry.key.as_ref(), algo, &params)
                .map_err(|e| e.to_string())?;
            let mut out = signed_name(&path, format);
            if let Some(dir) = &req.output_dir {
                out = Path::new(dir).join(out.file_name().unwrap());
            }
            std::fs::write(&out, sig).map_err(|e| e.to_string())?;
            Ok(out)
        })();
        results.push(match r {
            Ok(out) => json!({"file": f, "ok": true, "output": out.display().to_string()}),
            Err(e) => json!({"file": f, "ok": false, "error": e}),
        });
    }
    Ok(Value::Array(results))
}

#[tauri::command]
pub fn verify_file(path: String) -> Result<Value, String> {
    let data = std::fs::read(&path).map_err(|e| e.to_string())?;
    let r = afirma_signers::verify::verify(&data, None).map_err(|e| e.to_string())?;
    Ok(json!({
        "format": r.format.name(),
        "valid": r.is_valid(),
        "signers": r.signers.iter().map(|s| json!({
            "subject": s.subject,
            "valid": s.validity == afirma_signers::verify::Validity::Valid,
            "reason": match &s.validity { afirma_signers::verify::Validity::Invalid(m) => m.clone(), _ => String::new() },
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names() {
        assert_eq!(
            signed_name(Path::new("/a/doc.pdf"), SignFormat::Pades),
            PathBuf::from("/a/doc_signed.pdf")
        );
        assert_eq!(
            signed_name(Path::new("/a/doc.txt"), SignFormat::Cades),
            PathBuf::from("/a/doc.txt.csig")
        );
        assert_eq!(
            signed_name(Path::new("/a/f.xml"), SignFormat::Xades),
            PathBuf::from("/a/f.xml.xsig")
        );
    }
}
