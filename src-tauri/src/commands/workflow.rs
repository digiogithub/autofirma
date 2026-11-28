use crate::commands::{cosign, sign};
use crate::error::{AppError, AppResult};
use crate::models::{
    CosignRequest, PdfVisualOptions, SignRequest, SignWorkflowItemResult, SignWorkflowMemoryRequest,
    SignWorkflowRequest, SignWorkflowResponse,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DocumentWorkflowArtifact {
    artifact_type: String,
    version: u8,
    source_path: String,
    signature_b64: String,
}

fn is_pdf_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
}

fn is_likely_signed_pdf(bytes: &[u8]) -> bool {
    if !is_pdf_bytes(bytes) {
        return false;
    }
    let body = String::from_utf8_lossy(bytes);
    body.contains("/ByteRange") && body.contains("/Contents")
}

fn file_name_string(path: &Path) -> String {
    path.file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "archivo".to_string())
}

fn collect_input_files(input_path: &Path) -> AppResult<Vec<PathBuf>> {
    if input_path.is_file() {
        return Ok(vec![input_path.to_path_buf()]);
    }

    if !input_path.is_dir() {
        return Err(AppError::Validation(format!(
            "la ruta '{}' no es un archivo ni un directorio válido",
            input_path.display()
        )));
    }

    let mut files = Vec::new();
    let mut stack = vec![input_path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| AppError::Internal(format!("no se pudo leer directorio '{}': {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                AppError::Internal(format!("no se pudo iterar directorio '{}': {e}", dir.display()))
            })?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.is_file() {
                files.push(path);
            }
        }
    }

    files.sort();
    Ok(files)
}

fn detect_artifact_operation(bytes: &[u8], path: &Path) -> AppResult<(String, String)> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "pdf" || is_pdf_bytes(bytes) {
        if is_likely_signed_pdf(bytes) {
            return Ok(("PDF".to_string(), "cosign".to_string()));
        }
        return Ok(("PDF".to_string(), "sign".to_string()));
    }

    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        let artifact_type = v
            .get("artifact_type")
            .and_then(|x| x.as_str())
            .unwrap_or_default();

        if artifact_type == "pdf-signature-workflow-v1" {
            return Ok(("PDF".to_string(), "cosign".to_string()));
        }

        if artifact_type == "document-signature-workflow-v1" {
            return Ok(("DOCUMENT".to_string(), "cosign".to_string()));
        }
    }

    Ok(("DOCUMENT".to_string(), "sign".to_string()))
}

fn write_json_artifact<T: Serialize>(target: &Path, payload: &T) -> AppResult<()> {
    let body = serde_json::to_vec_pretty(payload)
        .map_err(|e| AppError::Internal(format!("no se pudo serializar artefacto: {e}")))?;
    std::fs::write(target, body).map_err(|e| {
        AppError::Internal(format!(
            "no se pudo escribir salida '{}': {e}",
            target.display()
        ))
    })
}

fn normalize_virtual_name(name: &str) -> String {
    let n = name.trim();
    if n.is_empty() {
        return "archivo".to_string();
    }

    n.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
}

fn process_bytes(
    bytes: &[u8],
    source_label: &str,
    source_name: &str,
    output_dir_opt: Option<&str>,
    default_output_dir_opt: Option<&str>,
    algorithm: &str,
    pkcs12: crate::models::Pkcs12Credentials,
    _pdf_options: &PdfVisualOptions,
) -> SignWorkflowItemResult {
    let source_path = PathBuf::from(source_name);
    let (format, operation) = match detect_artifact_operation(bytes, &source_path) {
        Ok(v) => v,
        Err(e) => {
            return SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "UNKNOWN".to_string(),
                detected_operation: "unknown".to_string(),
                success: false,
                detail: e.to_string(),
            }
        }
    };

    let output_dir = if let Some(out) = output_dir_opt {
        PathBuf::from(out)
    } else if let Some(out) = default_output_dir_opt {
        PathBuf::from(out)
    } else {
        PathBuf::from(".")
    };
    if let Err(e) = std::fs::create_dir_all(&output_dir) {
        return SignWorkflowItemResult {
            input_path: source_label.to_string(),
            output_path: None,
            detected_format: format,
            detected_operation: operation,
            success: false,
            detail: format!(
                "no se pudo crear/usar directorio de salida '{}': {e}",
                output_dir.display()
            ),
        };
    }

    let base_name = normalize_virtual_name(source_name);

    if format == "PDF" && operation == "sign" {
        let sign_req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            algorithm: algorithm.to_string(),
            pkcs12,
        };

        let signed = match sign::sign_pdf_impl(sign_req) {
            Ok(v) => v,
            Err(e) => {
                return SignWorkflowItemResult {
                    input_path: source_label.to_string(),
                    output_path: None,
                    detected_format: "PDF".to_string(),
                    detected_operation: "sign".to_string(),
                    success: false,
                    detail: e.to_string(),
                }
            }
        };

        let signed_pdf = match base64::engine::general_purpose::STANDARD.decode(signed.signature_b64) {
            Ok(v) => v,
            Err(e) => {
                return SignWorkflowItemResult {
                    input_path: source_label.to_string(),
                    output_path: None,
                    detected_format: "PDF".to_string(),
                    detected_operation: "sign".to_string(),
                    success: false,
                    detail: format!("salida de firma PDF inválida (base64): {e}"),
                }
            }
        };

        let target = output_dir.join(format!("{}.signed.pdf", base_name));
        return match std::fs::write(&target, signed_pdf) {
            Ok(_) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: Some(target.display().to_string()),
                detected_format: "PDF".to_string(),
                detected_operation: "sign".to_string(),
                success: true,
                detail: "PDF firmado (PAdES)".to_string(),
            },
            Err(e) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "PDF".to_string(),
                detected_operation: "sign".to_string(),
                success: false,
                detail: format!("no se pudo escribir PDF firmado '{}': {e}", target.display()),
            },
        };
    }

    if format == "PDF" && operation == "cosign" {
        let cosign_req = CosignRequest {
            existing_signature_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            algorithm: algorithm.to_string(),
            pkcs12,
        };

        let cosigned = match cosign::cosign_pdf_impl(cosign_req) {
            Ok(v) => v,
            Err(e) => {
                return SignWorkflowItemResult {
                    input_path: source_label.to_string(),
                    output_path: None,
                    detected_format: "PDF".to_string(),
                    detected_operation: "cosign".to_string(),
                    success: false,
                    detail: e.to_string(),
                }
            }
        };

        let cosigned_pdf = match base64::engine::general_purpose::STANDARD.decode(cosigned.signature_b64) {
            Ok(v) => v,
            Err(e) => {
                return SignWorkflowItemResult {
                    input_path: source_label.to_string(),
                    output_path: None,
                    detected_format: "PDF".to_string(),
                    detected_operation: "cosign".to_string(),
                    success: false,
                    detail: format!("salida de cofirma PDF inválida (base64): {e}"),
                }
            }
        };

        let target = output_dir.join(format!("{}.cosigned.pdf", base_name));
        return match std::fs::write(&target, cosigned_pdf) {
            Ok(_) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: Some(target.display().to_string()),
                detected_format: "PDF".to_string(),
                detected_operation: "cosign".to_string(),
                success: true,
                detail: "PDF cofirmado (PAdES)".to_string(),
            },
            Err(e) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "PDF".to_string(),
                detected_operation: "cosign".to_string(),
                success: false,
                detail: format!("no se pudo escribir PDF cofirmado '{}': {e}", target.display()),
            },
        };
    }

    if format == "DOCUMENT" && operation == "sign" {
        let sign_req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
            algorithm: algorithm.to_string(),
            pkcs12,
        };

        let signed = match sign::sign_cades_impl(sign_req) {
            Ok(v) => v,
            Err(e) => {
                return SignWorkflowItemResult {
                    input_path: source_label.to_string(),
                    output_path: None,
                    detected_format: "DOCUMENT".to_string(),
                    detected_operation: "sign".to_string(),
                    success: false,
                    detail: e.to_string(),
                }
            }
        };

        let artifact = DocumentWorkflowArtifact {
            artifact_type: "document-signature-workflow-v1".to_string(),
            version: 1,
            source_path: source_label.to_string(),
            signature_b64: signed.signature_b64,
        };

        let target = output_dir.join(format!("{}.signed.cades.json", base_name));
        return match write_json_artifact(&target, &artifact) {
            Ok(_) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: Some(target.display().to_string()),
                detected_format: "DOCUMENT".to_string(),
                detected_operation: "sign".to_string(),
                success: true,
                detail: "Documento firmado (contenedor interno)".to_string(),
            },
            Err(e) => SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "DOCUMENT".to_string(),
                detected_operation: "sign".to_string(),
                success: false,
                detail: e.to_string(),
            },
        };
    }

    let parsed = serde_json::from_slice::<DocumentWorkflowArtifact>(bytes);
    let artifact = match parsed {
        Ok(v) if v.artifact_type == "document-signature-workflow-v1" && v.version == 1 => v,
        _ => {
            return SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "DOCUMENT".to_string(),
                detected_operation: "cosign".to_string(),
                success: false,
                detail: "artefacto de documento no válido para cofirma".to_string(),
            }
        }
    };

    let cosign_req = CosignRequest {
        existing_signature_b64: artifact.signature_b64,
        algorithm: algorithm.to_string(),
        pkcs12,
    };

    let cosigned = match cosign::cosign_cades_impl(cosign_req) {
        Ok(v) => v,
        Err(e) => {
            return SignWorkflowItemResult {
                input_path: source_label.to_string(),
                output_path: None,
                detected_format: "DOCUMENT".to_string(),
                detected_operation: "cosign".to_string(),
                success: false,
                detail: e.to_string(),
            }
        }
    };

    let out_artifact = DocumentWorkflowArtifact {
        artifact_type: "document-signature-workflow-v1".to_string(),
        version: 1,
        source_path: artifact.source_path,
        signature_b64: cosigned.signature_b64,
    };

    let target = output_dir.join(format!("{}.cosigned.cades.json", base_name));
    match write_json_artifact(&target, &out_artifact) {
        Ok(_) => SignWorkflowItemResult {
            input_path: source_label.to_string(),
            output_path: Some(target.display().to_string()),
            detected_format: "DOCUMENT".to_string(),
            detected_operation: "cosign".to_string(),
            success: true,
            detail: "Documento cofirmado (contenedor interno)".to_string(),
        },
        Err(e) => SignWorkflowItemResult {
            input_path: source_label.to_string(),
            output_path: None,
            detected_format: "DOCUMENT".to_string(),
            detected_operation: "cosign".to_string(),
            success: false,
            detail: e.to_string(),
        },
    }
}

fn process_one(req: &SignWorkflowRequest, source: &Path) -> SignWorkflowItemResult {
    let source_label = source.display().to_string();

    let bytes = match std::fs::read(source) {
        Ok(b) => b,
        Err(e) => {
            return SignWorkflowItemResult {
                input_path: source_label,
                output_path: None,
                detected_format: "UNKNOWN".to_string(),
                detected_operation: "unknown".to_string(),
                success: false,
                detail: format!("no se pudo leer archivo: {e}"),
            }
        }
    };

    process_bytes(
        &bytes,
        &source_label,
        &file_name_string(source),
        req.output_dir.as_deref(),
        source.parent().map(|p| p.to_string_lossy().to_string()).as_deref(),
        &req.algorithm,
        req.pkcs12.clone(),
        &req.pdf_options,
    )
}

pub fn process_signing_workflow_impl(req: SignWorkflowRequest) -> AppResult<SignWorkflowResponse> {
    if req.input_path.trim().is_empty() {
        return Err(AppError::Validation(
            "input_path no puede estar vacío".to_string(),
        ));
    }

    let input = PathBuf::from(&req.input_path);
    let files = collect_input_files(&input)?;
    if files.is_empty() {
        return Err(AppError::Validation(
            "no se encontraron archivos para procesar".to_string(),
        ));
    }

    let mut items = Vec::with_capacity(files.len());
    for file in &files {
        items.push(process_one(&req, file));
    }

    let success_count = items.iter().filter(|i| i.success).count();
    let total = items.len();

    Ok(SignWorkflowResponse {
        total,
        success_count,
        failure_count: total - success_count,
        items,
    })
}

pub fn process_signing_workflow_memory_impl(
    req: SignWorkflowMemoryRequest,
) -> AppResult<SignWorkflowResponse> {
    if req.input_name.trim().is_empty() {
        return Err(AppError::Validation(
            "input_name no puede estar vacío".to_string(),
        ));
    }

    let bytes = base64::engine::general_purpose::STANDARD
        .decode(req.input_b64)
        .map_err(|e| AppError::Validation(format!("input_b64 no es base64 válido: {e}")))?;

    let item = process_bytes(
        &bytes,
        &req.input_name,
        &req.input_name,
        req.output_dir.as_deref(),
        None,
        &req.algorithm,
        req.pkcs12,
        &req.pdf_options,
    );

    Ok(SignWorkflowResponse {
        total: 1,
        success_count: if item.success { 1 } else { 0 },
        failure_count: if item.success { 0 } else { 1 },
        items: vec![item],
    })
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn process_signing_workflow(req: SignWorkflowRequest) -> AppResult<SignWorkflowResponse> {
    process_signing_workflow_impl(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn process_signing_workflow_memory(
    req: SignWorkflowMemoryRequest,
) -> AppResult<SignWorkflowResponse> {
    process_signing_workflow_memory_impl(req)
}
