use crate::crypto::{cades, pdf};
use crate::error::AppResult;
use crate::models::{CosignRequest, SignResponse};

pub fn cosign_cades_impl(req: CosignRequest) -> AppResult<SignResponse> {
    cades::cosign(req)
}

pub fn cosign_pdf_impl(req: CosignRequest) -> AppResult<SignResponse> {
    pdf::cosign(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn cosign_cades(req: CosignRequest) -> AppResult<SignResponse> {
    cosign_cades_impl(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn cosign_pdf(req: CosignRequest) -> AppResult<SignResponse> {
    cosign_pdf_impl(req)
}
