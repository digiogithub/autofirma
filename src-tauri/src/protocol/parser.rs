use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Sign,
    Cosign,
    SignPdf,
    CosignPdf,
    InspectPkcs12,
}

impl Operation {
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim() {
            "sign" => Ok(Self::Sign),
            "cosign" => Ok(Self::Cosign),
            "sign_pdf" => Ok(Self::SignPdf),
            "cosign_pdf" => Ok(Self::CosignPdf),
            "inspect_pkcs12" => Ok(Self::InspectPkcs12),
            other => Err(AppError::Protocol(format!(
                "operation no soportada '{other}'. Permitidas: sign, cosign, sign_pdf, cosign_pdf, inspect_pkcs12"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Cosign => "cosign",
            Self::SignPdf => "sign_pdf",
            Self::CosignPdf => "cosign_pdf",
            Self::InspectPkcs12 => "inspect_pkcs12",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedMessage {
    pub operation: Operation,
    pub payload: serde_json::Value,
}

pub fn parse_message(raw: &str) -> AppResult<ParsedMessage> {
    if raw.trim().is_empty() {
        return Err(AppError::Protocol(
            "mensaje de protocolo vacío".to_string(),
        ));
    }

    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| AppError::Protocol(e.to_string()))?;

    let object = value.as_object().ok_or_else(|| {
        AppError::Protocol("mensaje inválido: se esperaba un objeto JSON".to_string())
    })?;

    let operation_raw = object
        .get("operation")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AppError::Protocol("faltan campos requeridos en mensaje: operation".to_string())
        })?;

    let operation = Operation::parse(operation_raw)?;

    let payload = if let Some(payload) = object.get("payload") {
        if !payload.is_object() {
            return Err(AppError::Protocol(
                "campo payload inválido: se esperaba objeto JSON".to_string(),
            ));
        }
        payload.clone()
    } else {
        let mut normalized = serde_json::Map::new();
        for (key, value) in object {
            if key != "operation" {
                normalized.insert(key.clone(), value.clone());
            }
        }
        serde_json::Value::Object(normalized)
    };

    Ok(ParsedMessage {
        operation,
        payload,
    })
}
