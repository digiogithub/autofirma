use crate::error::{AppError, AppResult};
use crate::models::{Pkcs12InspectRequest, Pkcs12InspectResponse};
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use std::sync::OnceLock;

pub struct Pkcs12Identity {
    pub private_key: PKey<Private>,
    pub certificate: X509,
    pub subject_cn: String,
    pub serial_hex: String,
    pub alias: String,
}

fn needs_legacy_provider(openssl_error: &str) -> bool {
    let msg = openssl_error.to_ascii_lowercase();
    msg.contains("rc2-40-cbc")
        || msg.contains("inner_evp_generic_fetch")
        || msg.contains("algorithm (rc2")
        || msg.contains("unsupported")
}

fn enable_legacy_provider() -> Result<(), String> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();

    INIT.get_or_init(|| {
        let legacy = openssl::provider::Provider::load(None, "legacy")
            .map_err(|e| format!("no se pudo cargar provider 'legacy': {e}"))?;
        let default = openssl::provider::Provider::load(None, "default")
            .map_err(|e| format!("no se pudo cargar provider 'default': {e}"))?;

        // Mantener providers cargados durante toda la vida del proceso.
        std::mem::forget(legacy);
        std::mem::forget(default);

        Ok(())
    })
    .clone()
}

pub fn load_pkcs12_identity(path: &str, password: &str) -> AppResult<Pkcs12Identity> {
    if path.trim().is_empty() {
        return Err(AppError::Validation(
            "path no puede estar vacío para PKCS#12".to_string(),
        ));
    }

    if password.is_empty() {
        return Err(AppError::Validation(
            "password no puede estar vacío para PKCS#12".to_string(),
        ));
    }

    let der = std::fs::read(path)
        .map_err(|e| AppError::Keystore(format!("no se pudo leer PKCS#12 en '{}': {e}", path)))?;

    let pkcs12 = Pkcs12::from_der(&der)
        .map_err(|e| AppError::Keystore(format!("archivo PKCS#12 inválido: {e}")))?;

    let parsed = match pkcs12.parse2(password) {
        Ok(parsed) => parsed,
        Err(first_error) => {
            let first_error_text = first_error.to_string();
            if needs_legacy_provider(&first_error_text) {
                enable_legacy_provider().map_err(|provider_error| {
                    AppError::Keystore(format!(
                        "contenedor PKCS#12 legacy detectado, pero no se pudo habilitar compatibilidad OpenSSL: {provider_error}"
                    ))
                })?;

                pkcs12.parse2(password).map_err(|retry_error| {
                    AppError::Keystore(format!(
                        "password PKCS#12 incorrecta o contenedor no soportado tras habilitar legacy provider: {retry_error}"
                    ))
                })?
            } else {
                return Err(AppError::Keystore(format!(
                    "password PKCS#12 incorrecta o contenedor no soportado: {first_error_text}"
                )));
            }
        }
    };

    let private_key = parsed
        .pkey
        .ok_or_else(|| AppError::Keystore("PKCS#12 sin clave privada".to_string()))?;

    let certificate = parsed
        .cert
        .ok_or_else(|| AppError::Keystore("PKCS#12 sin certificado".to_string()))?;

    let subject_cn = extract_subject_cn(&certificate)?;
    let serial_hex = extract_serial_hex(&certificate)?;
    let alias = build_logical_alias(&subject_cn, &serial_hex);

    Ok(Pkcs12Identity {
        private_key,
        certificate,
        subject_cn,
        serial_hex,
        alias,
    })
}

fn extract_subject_cn(cert: &X509) -> AppResult<String> {
    let subject = cert.subject_name();
    let mut entries = subject.entries_by_nid(Nid::COMMONNAME);
    let cn_entry = entries
        .next()
        .ok_or_else(|| AppError::Keystore("certificado sin Subject CN".to_string()))?;

    let cn = cn_entry
        .data()
        .as_utf8()
        .map_err(|e| AppError::Keystore(format!("Subject CN no UTF-8 válido: {e}")))?
        .to_string();

    if cn.trim().is_empty() {
        return Err(AppError::Keystore(
            "Subject CN vacío en certificado PKCS#12".to_string(),
        ));
    }

    Ok(cn)
}

fn extract_serial_hex(cert: &X509) -> AppResult<String> {
    cert.serial_number()
        .to_bn()
        .and_then(|bn| bn.to_hex_str())
        .map(|hex| hex.to_string())
        .map_err(|e| AppError::Keystore(format!("no se pudo obtener serial del certificado: {e}")))
}

fn build_logical_alias(subject_cn: &str, serial_hex: &str) -> String {
    let normalized_cn = subject_cn
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();

    let suffix = if serial_hex.len() > 8 {
        &serial_hex[serial_hex.len() - 8..]
    } else {
        serial_hex
    };

    if normalized_cn.is_empty() {
        format!("pkcs12-{suffix}")
    } else {
        format!("{normalized_cn}-{suffix}")
    }
}

pub fn inspect_pkcs12(req: Pkcs12InspectRequest) -> AppResult<Pkcs12InspectResponse> {
    let identity = load_pkcs12_identity(&req.path, &req.password)?;

    Ok(Pkcs12InspectResponse {
        subject_cn: identity.subject_cn,
        serial_hex: identity.serial_hex,
        alias: identity.alias,
    })
}
