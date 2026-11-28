use crate::error::{AppError, AppResult};
use crate::models::{CosignRequest, SignRequest, SignResponse};
use base64::Engine;
use openssl::hash::MessageDigest;
use openssl::sha::sha256;
use openssl::sign::Signer;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keystore::pkcs12::load_pkcs12_identity;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CosignContainer {
    container_type: String,
    version: u8,
    signatures: Vec<CosignEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CosignEntry {
    alias: String,
    subject_cn: String,
    serial_hex: String,
    algorithm: String,
    signature_b64: String,
    signed_data_sha256_b64: String,
    created_at_epoch_ms: u64,
}

fn now_epoch_ms() -> AppResult<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Internal(format!("reloj del sistema inválido: {e}")))?;
    Ok(duration.as_millis() as u64)
}

fn decode_b64(label: &str, value: &str) -> AppResult<Vec<u8>> {
    if value.trim().is_empty() {
        return Err(AppError::Validation(format!("{label} no puede estar vacío")));
    }

    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|e| AppError::Validation(format!("{label} no es base64 válido: {e}")))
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

fn sign_bytes_with_pkcs12(data: &[u8], algorithm: &str, path: &str, password: &str) -> AppResult<CosignEntry> {
    let identity = load_pkcs12_identity(path, password)?;
    let digest = digest_from_algorithm(algorithm)?;

    let mut signer = Signer::new(digest, &identity.private_key)
        .map_err(|e| AppError::Crypto(format!("no se pudo inicializar firma RSA: {e}")))?;
    signer
        .update(data)
        .map_err(|e| AppError::Crypto(format!("no se pudieron cargar datos para firmar: {e}")))?;
    let signature = signer
        .sign_to_vec()
        .map_err(|e| AppError::Crypto(format!("falló la operación de firma RSA: {e}")))?;

    Ok(CosignEntry {
        alias: identity.alias,
        subject_cn: identity.subject_cn,
        serial_hex: identity.serial_hex,
        algorithm: algorithm.to_string(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(signature),
        signed_data_sha256_b64: base64::engine::general_purpose::STANDARD.encode(sha256(data)),
        created_at_epoch_ms: now_epoch_ms()?,
    })
}

pub fn sign(req: SignRequest) -> AppResult<SignResponse> {
    let input = decode_b64("input_b64", &req.input_b64)?;
    let entry = sign_bytes_with_pkcs12(
        &input,
        &req.algorithm,
        &req.pkcs12.path,
        &req.pkcs12.password,
    )?;

    Ok(SignResponse {
        format: "CAdES".to_string(),
        signature_b64: entry.signature_b64,
        warnings: vec![],
    })
}

pub fn cosign(req: CosignRequest) -> AppResult<SignResponse> {
    let existing_signature_bytes = decode_b64("existing_signature_b64", &req.existing_signature_b64)?;

    let mut container = match serde_json::from_slice::<CosignContainer>(&existing_signature_bytes) {
        Ok(parsed) if parsed.container_type == "CAdES-Internal-CoSign" && parsed.version == 1 => {
            parsed
        }
        _ => CosignContainer {
            container_type: "CAdES-Internal-CoSign".to_string(),
            version: 1,
            signatures: vec![CosignEntry {
                alias: "legacy-0".to_string(),
                subject_cn: "legacy-signature".to_string(),
                serial_hex: "unknown".to_string(),
                algorithm: "unknown".to_string(),
                signature_b64: req.existing_signature_b64.clone(),
                signed_data_sha256_b64: base64::engine::general_purpose::STANDARD
                    .encode(sha256(&existing_signature_bytes)),
                created_at_epoch_ms: now_epoch_ms()?,
            }],
        },
    };

    let new_entry = sign_bytes_with_pkcs12(
        &existing_signature_bytes,
        &req.algorithm,
        &req.pkcs12.path,
        &req.pkcs12.password,
    )?;
    container.signatures.push(new_entry);

    let serialized = serde_json::to_vec(&container).map_err(|e| {
        AppError::Internal(format!("no se pudo serializar contenedor de cofirma CAdES: {e}"))
    })?;

    if container.signatures.len() < 2 {
        return Err(AppError::Internal(
            "contenedor de cofirma inválido: se esperaban al menos dos firmas".to_string(),
        ));
    }

    Ok(SignResponse {
        format: "CAdES-CoSign-Internal".to_string(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(serialized),
        warnings: vec![
            "Contenedor de cofirma interno JSON base64: no equivale a CAdES completo".to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::{cosign, sign, CosignContainer};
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
            .append_entry_by_text("CN", "Unit Test Signer")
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
        pkcs12_builder.name("test-alias");
        pkcs12_builder.pkey(&pkey);
        pkcs12_builder.cert(&cert);
        let pkcs12 = pkcs12_builder
            .build2(password)
            .expect("pkcs12 build failed");
        let der = pkcs12.to_der().expect("pkcs12 der failed");
        fs::write(path, der).expect("write pkcs12 failed");
    }

    #[test]
    fn sign_document_generates_real_base64_signature() {
        let dir = tempfile::tempdir().expect("tempdir failed");
        let p12_path = dir.path().join("unit-test.p12");
        create_test_pkcs12(&p12_path, "1234");

        let req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(b"hola mundo"),
            algorithm: "SHA256withRSA".to_string(),
            pkcs12: Pkcs12Credentials {
                path: p12_path.to_string_lossy().to_string(),
                password: "1234".to_string(),
            },
        };

        let response = sign(req).expect("sign failed");
        assert_eq!(response.format, "CAdES");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(response.signature_b64)
            .expect("signature decode failed");
        assert!(!raw.is_empty());
    }

    #[test]
    fn cosign_document_wraps_existing_signature_and_adds_new_one() {
        let dir = tempfile::tempdir().expect("tempdir failed");
        let p12_path = dir.path().join("unit-test.p12");
        create_test_pkcs12(&p12_path, "1234");

        let sign_req = SignRequest {
            input_b64: base64::engine::general_purpose::STANDARD.encode(b"contenido para firma"),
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
        let result = cosign(cosign_req).expect("cosign failed");

        let decoded = base64::engine::general_purpose::STANDARD
            .decode(result.signature_b64)
            .expect("container decode failed");
        let container: CosignContainer =
            serde_json::from_slice(&decoded).expect("container parse failed");
        assert_eq!(container.container_type, "CAdES-Internal-CoSign");
        assert_eq!(container.signatures.len(), 2);
        assert_eq!(container.signatures[1].algorithm, "SHA512withRSA");
    }
}
