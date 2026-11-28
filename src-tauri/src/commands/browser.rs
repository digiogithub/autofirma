use crate::error::AppResult;
use crate::models::{BrowserOpenRequest, BrowserOpenResponse};
use crate::protocol::websocket::{
    get_ws_bridge_status, start_ws_bridge, stop_ws_bridge, WsBridgeStatus,
};

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn open_browser_url(req: BrowserOpenRequest) -> AppResult<BrowserOpenResponse> {
    let allowed = req.url.starts_with("http://") || req.url.starts_with("https://");
    let detail = if allowed {
        "URL aceptada para apertura (placeholder, sin integración nativa aún).".to_string()
    } else {
        "URL rechazada: solo se permiten esquemas http/https.".to_string()
    };

    Ok(BrowserOpenResponse {
        accepted: allowed,
        detail,
    })
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn start_browser_bridge(bind_addr: Option<String>) -> AppResult<WsBridgeStatus> {
    start_ws_bridge(bind_addr.as_deref())
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn stop_browser_bridge() -> AppResult<WsBridgeStatus> {
    stop_ws_bridge()
}

#[cfg_attr(feature = "tauri-app", tauri::command)]
pub async fn get_browser_bridge_status() -> AppResult<WsBridgeStatus> {
    get_ws_bridge_status()
}
