use crate::error::AppResult;
use crate::keystore::{pkcs12, system};
use crate::models::{KeystoreInfo, Pkcs12InspectRequest, Pkcs12InspectResponse};

pub fn inspect_pkcs12_impl(req: Pkcs12InspectRequest) -> AppResult<Pkcs12InspectResponse> {
    pkcs12::inspect_pkcs12(req)
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn list_system_keystores() -> AppResult<Vec<KeystoreInfo>> {
    system::list_system_keystores()
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn inspect_pkcs12(req: Pkcs12InspectRequest) -> AppResult<Pkcs12InspectResponse> {
    inspect_pkcs12_impl(req)
}
