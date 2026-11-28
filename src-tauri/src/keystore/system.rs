use crate::error::AppResult;
use crate::models::KeystoreInfo;

pub fn list_system_keystores() -> AppResult<Vec<KeystoreInfo>> {
    Ok(vec![
        KeystoreInfo {
            id: "system-default".to_string(),
            provider: std::env::consts::OS.to_string(),
            description: "Keystore del sistema (placeholder)".to_string(),
        },
        KeystoreInfo {
            id: "pkcs12".to_string(),
            provider: "file".to_string(),
            description: "Contenedor PKCS#12 externo".to_string(),
        },
    ])
}
