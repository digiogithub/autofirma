pub mod commands;
pub mod crypto;
pub mod error;
pub mod keystore;
pub mod models;
pub mod protocol;

#[cfg(feature = "tauri-app")]
pub fn app_builder() -> tauri::Builder<tauri::Wry> {
    tauri::Builder::default().invoke_handler(tauri::generate_handler![
        commands::keystore::list_system_keystores,
        commands::keystore::inspect_pkcs12,
        commands::sign::sign_cades,
        commands::sign::sign_pdf,
        commands::cosign::cosign_cades,
        commands::cosign::cosign_pdf,
        commands::browser::open_browser_url,
        commands::browser::start_browser_bridge,
        commands::browser::stop_browser_bridge,
        commands::browser::get_browser_bridge_status,
        commands::workflow::process_signing_workflow,
        commands::workflow::process_signing_workflow_memory,
    ])
}

#[cfg(feature = "tauri-app")]
pub fn run() {
    app_builder()
    .run(tauri::generate_context!())
        .expect("error al ejecutar la aplicación Tauri");
}
