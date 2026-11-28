//! Autofirma desktop app.
//!
//! - `autofirma-desktop afirma://...`: invoked by the browser (protocol mode). Runs the
//!   operation (or the WebSocket server for `afirma://websocket`) and exits.
//! - `autofirma-desktop --install` / `--uninstall`: per-user configuration.
//! - `autofirma-desktop`: local signing window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod install;
mod local;
mod stores;
mod ui;

use afirma_protocol::dispatcher::{Channel, Dispatcher};
use afirma_protocol::tls::Identity;
use afirma_protocol::ws::{WsConfig, WsServer};
use afirma_protocol::ProtocolVersion;
use std::sync::Arc;
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--install") => {
            let exe = std::env::current_exe().unwrap_or_else(|_| "autofirma-desktop".into());
            for l in install::install(&install::home(), &exe).lines {
                println!("{l}");
            }
            return;
        }
        Some("--uninstall") => {
            for l in install::uninstall(&install::home()).lines {
                println!("{l}");
            }
            return;
        }
        _ => {}
    }
    let protocol_url = args.get(1).filter(|a| a.starts_with("afirma://")).cloned();
    run(protocol_url);
}

fn run(protocol_url: Option<String>) {
    let dialogs = Arc::new(ui::Dialogs::default());
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(dialogs.clone())
        .invoke_handler(tauri::generate_handler![
            ui::dialog_request,
            ui::dialog_respond,
            local::pick_files,
            local::pick_file,
            local::sign_files,
            local::verify_file,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let desktop_ui = Arc::new(ui::DesktopUi {
                app: handle.clone(),
                dialogs: dialogs.clone(),
            });
            app.manage(desktop_ui.clone());
            match protocol_url {
                None => {
                    WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                        .title("Autofirma")
                        .inner_size(860.0, 640.0)
                        .build()?;
                }
                Some(url) => {
                    let stores = Arc::new(stores::DesktopStores {
                        ui: desktop_ui.clone(),
                        default: None,
                    });
                    let dispatcher = Arc::new(Dispatcher::new(desktop_ui, stores));
                    std::thread::spawn(move || {
                        protocol_mode(&url, dispatcher);
                        handle.exit(0);
                    });
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error building the application")
        .run(|_app, event| {
            // Protocol mode has no windows most of the time: keep running until the worker exits.
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}

fn protocol_mode(url: &str, dispatcher: Arc<Dispatcher>) {
    if url.starts_with("afirma://websocket") {
        let cfg = match WsConfig::from_launch_url(url) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}");
                return;
            }
        };
        let dir = install::app_dir(&install::home());
        let tls = match Identity::load_or_create(&dir).and_then(|i| i.server_config()) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{e}");
                return;
            }
        };
        match WsServer::bind(cfg, tls, dispatcher) {
            Ok(server) => {
                let _ = server.run();
            }
            Err(e) => eprintln!("No se pudo abrir el puerto del WebSocket: {e}"),
        }
    } else {
        let out = dispatcher.handle(url, Channel::Servlet, ProtocolVersion::V0);
        eprintln!("{}", out.chars().take(200).collect::<String>());
    }
}
