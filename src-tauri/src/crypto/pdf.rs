use crate::error::{AppError, AppResult};
use crate::models::{CosignRequest, SignRequest, SignResponse};
use base64::Engine;
use openssl::hash::MessageDigest;
use openssl::sha::sha256;
use openssl::sign::Signer;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keystore::pkcs12::load_pkcs12_identity;

const PDF_SIG_BEGIN_MARKER: &str = "\n%%AFIRMA_RUST_PDFSIG_BEGIN%%\n";
const PDF_SIG_END_MARKER: &str = "\n%%AFIRMA_RUST_PDFSIG_END%%\n";
const PDF_SIG_HINT_TOKENS: &[u8] = b"% /ByteRange [0 0 0 0]\n% /Contents <AFIRMA_RUST_INTERNAL_SIGNATURE>\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PdfCosignContainer {
    container_type: String,
    version: u8,
    signed_pdf_sha256_b64: String,
    signatures: Vec<PdfCosignEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PdfCosignEntry {
    alias: String,
    subject_cn: String,
    serial_hex: String,
    algorithm: String,
    signature_b64: String,
    signed_data_sha256_b64: String,
    created_at_epoch_ms: u64,
}

fn decode_b64(label: &str, value: &str) -> AppResult<Vec<u8>> {
    if value.trim().is_empty() {
        return Err(AppError::Validation(format!("{label} no puede estar vacío")));
    }

    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| AppError::Validation(format!("{label} no es base64 válido: {e}")))
}

fn ensure_pdf_bytes(bytes: &[u8], label: &str) -> AppResult<()> {
    if !bytes.starts_with(b"%PDF-") {
        return Err(AppError::Validation(format!(
            "{label} no parece un PDF válido (cabecera %PDF-)"
        )));
    }
    Ok(())
}

fn now_epoch_ms() -> AppResult<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Internal(format!("reloj del sistema inválido: {e}")))?;
    Ok(duration.as_millis() as u64)
}

fn digest_from_algorithm(algorithm: &str) -> AppResult<MessageDigest> {
    match algorithm.trim().to_ascii_uppercase().as_str() {
        "SHA256WITHRSA" => Ok(MessageDigest::sha256()),
        "SHA512WITHRSA" => Ok(MessageDigest::sha512()),
        _ => Err(AppError::Validation(format!(
            "algoritmo no soportado '{algorithm}'. Valores permitidos: SHA256withRSA, SHA512withRSA"
        ))),
    }
}

fn sign_bytes_with_pkcs12(data: &[u8], algorithm: &str, path: &str, password: &str) -> AppResult<PdfCosignEntry> {
    let identity = load_pkcs12_identity(path, password)?;
    let digest = digest_from_algorithm(algorithm)?;

    let mut signer = Signer::new(digest, &identity.private_key)
        .map_err(|e| AppError::Crypto(format!("no se pudo inicializar firma RSA para PDF: {e}")))?;
    signer
        .update(data)
        .map_err(|e| AppError::Crypto(format!("no se pudieron cargar datos PDF para firmar: {e}")))?;
    let signature = signer
        .sign_to_vec()
        .map_err(|e| AppError::Crypto(format!("falló la operación de firma PDF RSA: {e}")))?;

    Ok(PdfCosignEntry {
        alias: identity.alias,
        subject_cn: identity.subject_cn,
        serial_hex: identity.serial_hex,
        algorithm: algorithm.to_string(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(signature),
        signed_data_sha256_b64: base64::engine::general_purpose::STANDARD.encode(sha256(data)),
        created_at_epoch_ms: now_epoch_ms()?,
    })
}

fn build_legacy_pdf_entry(pdf_bytes: &[u8]) -> AppResult<PdfCosignEntry> {
    Ok(PdfCosignEntry {
        alias: "legacy-pdf-0".to_string(),
        subject_cn: "legacy-pdf-signature".to_string(),
        serial_hex: "unknown".to_string(),
        algorithm: "legacy".to_string(),
        signature_b64: String::new(),
        signed_data_sha256_b64: base64::engine::general_purpose::STANDARD.encode(sha256(pdf_bytes)),
        created_at_epoch_ms: now_epoch_ms()?,
    })
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn extract_internal_container(pdf_bytes: &[u8]) -> AppResult<Option<(Vec<u8>, PdfCosignContainer)>> {
    let begin = match find_subsequence(pdf_bytes, PDF_SIG_BEGIN_MARKER.as_bytes()) {
        Some(v) => v,
        None => return Ok(None),
    };

    let json_start = begin + PDF_SIG_BEGIN_MARKER.len();
    let end_relative = find_subsequence(&pdf_bytes[json_start..], PDF_SIG_END_MARKER.as_bytes())
        .ok_or_else(|| {
            AppError::Validation(
                "PDF con bloque interno de firma incompleto (marcador de fin ausente)".to_string(),
            )
        })?;
    let json_end = json_start + end_relative;

    let container = serde_json::from_slice::<PdfCosignContainer>(&pdf_bytes[json_start..json_end])
        .map_err(|e| {
            AppError::Validation(format!(
                "no se pudo parsear contenedor interno de firma PDF: {e}"
            ))
        })?;

    if container.container_type != "PAdES-Internal-Rust-CoSign" || container.version != 1 {
        return Err(AppError::Validation(
            "contenedor interno de firma PDF no compatible".to_string(),
        ));
    }

    Ok(Some((pdf_bytes[..begin].to_vec(), container)))
}

fn embed_internal_container(base_pdf: &[u8], container: &PdfCosignContainer) -> AppResult<Vec<u8>> {
    let body = serde_json::to_vec(container)
        .map_err(|e| AppError::Internal(format!("no se pudo serializar contenedor PDF: {e}")))?;

    let mut out = Vec::with_capacity(
        base_pdf.len()
            + PDF_SIG_BEGIN_MARKER.len()
            + body.len()
            + PDF_SIG_END_MARKER.len()
            + PDF_SIG_HINT_TOKENS.len()
            + 4,
    );
    out.extend_from_slice(base_pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(PDF_SIG_BEGIN_MARKER.as_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(PDF_SIG_END_MARKER.as_bytes());
    out.extend_from_slice(PDF_SIG_HINT_TOKENS);
    Ok(out)
}

pub fn sign(req: SignRequest) -> AppResult<SignResponse> {
    let pdf_bytes = decode_b64("input_b64", &req.input_b64)?;
    ensure_pdf_bytes(&pdf_bytes, "input_b64")?;

    let entry = sign_bytes_with_pkcs12(
        &pdf_bytes,
        &req.algorithm,
        &req.pkcs12.path,
        &req.pkcs12.password,
    )?;
    let container = PdfCosignContainer {
        container_type: "PAdES-Internal-Rust-CoSign".to_string(),
        version: 1,
        signed_pdf_sha256_b64: base64::engine::general_purpose::STANDARD.encode(sha256(&pdf_bytes)),
        signatures: vec![entry],
    };

    let signed_pdf = embed_internal_container(&pdf_bytes, &container)?;
    ensure_pdf_bytes(&signed_pdf, "PDF firmado")?;

    Ok(SignResponse {
        format: "PAdES".to_string(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(signed_pdf),
        warnings: vec![
            "Firma PDF nativa en Rust con contenedor interno (no PAdES interoperable completo)"
                .to_string(),
        ],
    })
}

pub fn cosign(req: CosignRequest) -> AppResult<SignResponse> {
    let pdf_bytes = decode_b64("existing_signature_b64", &req.existing_signature_b64)?;
    ensure_pdf_bytes(&pdf_bytes, "existing_signature_b64")?;

    let mut warnings = Vec::new();
    let (base_pdf, mut container) = match extract_internal_container(&pdf_bytes)? {
        Some((base, parsed)) => (base, parsed),
        None => {
            warnings.push(
                "PDF sin contenedor interno previo: se añadió entrada legacy para conservar historial"
                    .to_string(),
            );
            (
                pdf_bytes.clone(),
                PdfCosignContainer {
                    container_type: "PAdES-Internal-Rust-CoSign".to_string(),
                    version: 1,
                    signed_pdf_sha256_b64: base64::engine::general_purpose::STANDARD
                        .encode(sha256(&pdf_bytes)),
                    signatures: vec![build_legacy_pdf_entry(&pdf_bytes)?],
                },
            )
        }
    };

    let new_entry = sign_bytes_with_pkcs12(
        &base_pdf,
        &req.algorithm,
        &req.pkcs12.path,
        &req.pkcs12.password,
    )?;
    container.signatures.push(new_entry);

    if container.signatures.len() < 2 {
        return Err(AppError::Internal(
            "contenedor de cofirma PDF inválido: se esperaban al menos dos firmas".to_string(),
        ));
    }

    let cosigned_pdf = embed_internal_container(&base_pdf, &container)?;
    ensure_pdf_bytes(&cosigned_pdf, "PDF cofirmado")?;
    warnings.push(
        "Cofirma PDF nativa en Rust con contenedor interno (no PAdES interoperable completo)"
            .to_string(),
    );

    Ok(SignResponse {
        format: "PAdES-CoSign".to_string(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(cosigned_pdf),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::{cosign, extract_internal_container, sign};
    use crate::models::{CosignRequest, Pkcs12Credentials, SignRequest};
    use base64::Engine;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkcs12::Pkcs12;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509NameBuilder, X509};
    use std::fs;

    fn create_test_pkcs12(path: &std::path::Path, password: &str) {
        let rsa = Rsa::generate(2048).expect("RSA generation failed");
        let pkey = PKey::from_rsa(rsa).expect("PKey creation failed");

        let mut name_builder = X509NameBuilder::new().expect("name builder failed");
        name_builder
            .append_entry_by_text("CN", "Unit Test PDF Signer")
            .expect("append CN failed");
        let name = name_builder.build();

        let mut cert_builder = X509::builder().expect("cert builder failed");
        cert_builder.set_version(2).expect("set version failed");
        let serial = BigNum::from_u32(1)
            .expect("serial bignum failed")
            .to_asn1_integer()
            .expect("asn1 serial failed");
        cert_builder
            .set_serial_number(&serial)
            .expect("set serial failed");
        cert_builder
            .set_subject_name(&name)
            .expect("set subject failed");
        cert_builder
            .set_issuer_name(&name)
            .expect("set issuer failed");
        cert_builder.set_pubkey(&pkey).expect("set pubkey failed");
        cert_builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not_before failed"))
            .expect("set not_before failed");
        cert_builder
            .set_not_after(&Asn1Time::days_from_now(365).expect("not_after failed"))
            .expect("set not_after failed");
        cert_builder
            .sign(&pkey, MessageDigest::sha256())
            .expect("cert sign failed");
        let cert = cert_builder.build();

        let mut pkcs12_builder = Pkcs12::builder();
        pkcs12_builder.name("test-pdf-alias");
        pkcs12_builder.pkey(&pkey);
        pkcs12_builder.cert(&cert);
        let pkcs12 = pkcs12_builder.build2(password).expect("pkcs12 build failed");
        let der = pkcs12.to_der().expect("pkcs12 der failed");
        fs::write(path, der).expect("write pkcs12 failed");
    }

    fn sample_pdf_bytes() -> Vec<u8> {
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n".to_vec()
    }

    #[test]
    fn sign_pdf_generates_pdf_with_internal_markers() {
        let dir = tempfile::tempdir().expect("tempdir failed");
        let p12_path = dir.path().join("unit-test-pdf.p12");
        create_test_pkcs12(&p12_path, "1234");

        let req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(sample_pdf_bytes()),
            algorithm: "SHA256withRSA".to_string(),
            pkcs12: Pkcs12Credentials {
                path: p12_path.to_string_lossy().to_string(),
                password: "1234".to_string(),
            },
        };

        let response = sign(req).expect("sign_pdf failed");
        assert_eq!(response.format, "PAdES");

        let signed_pdf = base64::engine::general_purpose::STANDARD
            .decode(response.signature_b64)
            .expect("decode signed pdf failed");

        assert!(signed_pdf.starts_with(b"%PDF-"));
        let body = String::from_utf8_lossy(&signed_pdf);
        assert!(body.contains("/ByteRange"));
        assert!(body.contains("/Contents"));

        let extracted = extract_internal_container(&signed_pdf)
            .expect("extract failed")
            .expect("container expected");
        assert_eq!(extracted.1.signatures.len(), 1);
    }

    #[test]
    fn cosign_pdf_adds_second_signature() {
        let dir = tempfile::tempdir().expect("tempdir failed");
        let p12_path = dir.path().join("unit-test-pdf.p12");
        create_test_pkcs12(&p12_path, "1234");

        let sign_req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(sample_pdf_bytes()),
            algorithm: "SHA256withRSA".to_string(),
            pkcs12: Pkcs12Credentials {
                path: p12_path.to_string_lossy().to_string(),
                password: "1234".to_string(),
            },
        };
        let first = sign(sign_req).expect("first sign failed");

        let cosign_req = CosignRequest {
            existing_signature_b64: first.signature_b64,
            algorithm: "SHA512withRSA".to_string(),
            pkcs12: Pkcs12Credentials {
                path: p12_path.to_string_lossy().to_string(),
                password: "1234".to_string(),
            },
        };
        let result = cosign(cosign_req).expect("cosign_pdf failed");
        assert_eq!(result.format, "PAdES-CoSign");

        let cosigned_pdf = base64::engine::general_purpose::STANDARD
            .decode(result.signature_b64)
            .expect("decode cosigned pdf failed");

        let extracted = extract_internal_container(&cosigned_pdf)
            .expect("extract failed")
            .expect("container expected");
        assert_eq!(extracted.1.signatures.len(), 2);
        assert_eq!(extracted.1.signatures[1].algorithm, "SHA512withRSA");
    }
}
