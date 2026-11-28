use crate::crypto::{cades, pdf};
use crate::error::AppResult;
use crate::models::{SignRequest, SignResponse};

pub fn sign_cades_impl(req: SignRequest) -> AppResult<SignResponse> {
    cades::sign(req)
}

pub fn sign_pdf_impl(req: SignRequest) -> AppResult<SignResponse> {
    pdf::sign(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn sign_cades(req: SignRequest) -> AppResult<SignResponse> {
    sign_cades_impl(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn sign_pdf(req: SignRequest) -> AppResult<SignResponse> {
    sign_pdf_impl(req)
}
