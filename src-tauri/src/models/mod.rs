use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreInfo {
    pub id: String,
    pub provider: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs12InspectRequest {
    pub path: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs12InspectResponse {
    pub subject_cn: String,
    pub serial_hex: String,
    pub alias: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pkcs12Credentials {
    pub path: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    pub input_b64: String,
    pub algorithm: String,
    pub pkcs12: Pkcs12Credentials,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignResponse {
    pub format: String,
    pub signature_b64: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosignRequest {
    pub existing_signature_b64: String,
    pub algorithm: String,
    pub pkcs12: Pkcs12Credentials,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserOpenRequest {
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserOpenResponse {
    pub accepted: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfVisualOptions {
    pub sign_all_pages: bool,
    pub sign_page: Option<u32>,
    pub visible_signature: bool,
    pub image_path: Option<String>,
    pub image_all_pages: bool,
    pub image_page: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignWorkflowRequest {
    pub input_path: String,
    pub output_dir: Option<String>,
    pub algorithm: String,
    pub pkcs12: Pkcs12Credentials,
    pub pdf_options: PdfVisualOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignWorkflowMemoryRequest {
    pub input_name: String,
    pub input_b64: String,
    pub output_dir: Option<String>,
    pub algorithm: String,
    pub pkcs12: Pkcs12Credentials,
    pub pdf_options: PdfVisualOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignWorkflowItemResult {
    pub input_path: String,
    pub output_path: Option<String>,
    pub detected_format: String,
    pub detected_operation: String,
    pub success: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignWorkflowResponse {
    pub total: usize,
    pub success_count: usize,
    pub failure_count: usize,
    pub items: Vec<SignWorkflowItemResult>,
}
