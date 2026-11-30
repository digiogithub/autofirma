//! Dialogs shown on demand by the protocol worker (certificate selection, passwords, files).
//!
//! The worker thread registers a request, opens a `dialog-<id>` window and blocks until the
//! page answers through `dialog_respond` (or the window is closed: cancellation).

use afirma_keystore::KeyEntry;
use afirma_protocol::dispatcher::{FileRequest, Interaction};
use afirma_protocol::{errors, ProtocolError};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;

#[derive(Default)]
pub struct Dialogs {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, (Value, Sender<Value>)>>,
}

impl Dialogs {
    /// Opens a dialog window and waits for its answer (`Value::Null` on close).
    pub fn ask(&self, app: &AppHandle, request: Value, size: (f64, f64)) -> Value {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = channel();
        self.pending
            .lock()
            .unwrap()
            .insert(id, (request.clone(), tx));
        let title = request
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("Autofirma")
            .to_string();
        let label = format!("dialog-{id}");
        let app2 = app.clone();
        let label2 = label.clone();
        let _ = app.run_on_main_thread(move || {
            let built = WebviewWindowBuilder::new(
                &app2,
                &label2,
                WebviewUrl::App(format!("dialog.html?id={id}").into()),
            )
            .title(title)
            .inner_size(size.0, size.1)
            .resizable(true)
            .always_on_top(true)
            .focused(true)
            .center()
            .build();
            if let Ok(w) = built {
                let app3 = app2.clone();
                w.on_window_event(move |e| {
                    if let tauri::WindowEvent::Destroyed = e {
                        if let Some(d) = app3.try_state::<Arc<Dialogs>>() {
                            d.respond(id, Value::Null);
                        }
                    }
                });
            }
        });
        let answer = rx.recv().unwrap_or(Value::Null);
        if let Some(w) = app.get_webview_window(&label) {
            let _ = w.destroy();
        }
        answer
    }

    pub fn request(&self, id: u64) -> Option<Value> {
        self.pending
            .lock()
            .unwrap()
            .get(&id)
            .map(|(r, _)| r.clone())
    }

    pub fn respond(&self, id: u64, value: Value) {
        if let Some((_, tx)) = self.pending.lock().unwrap().remove(&id) {
            let _ = tx.send(value);
        }
    }
}

#[tauri::command]
pub fn dialog_request(id: u64, dialogs: tauri::State<'_, Arc<Dialogs>>) -> Option<Value> {
    dialogs.request(id)
}

#[tauri::command]
pub fn dialog_respond(id: u64, value: Value, dialogs: tauri::State<'_, Arc<Dialogs>>) {
    dialogs.respond(id, value);
}

fn fmt_time(t: std::time::SystemTime) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    time_fmt(secs)
}

fn time_fmt(secs: i64) -> String {
    // Civil date from days since epoch (UTC).
    let days = secs.div_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{d:02}/{m:02}/{y:04}")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn describe(entries: &[KeyEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|e| {
                let c = e.certificate();
                json!({
                    "alias": e.alias,
                    "subject": c.subject_cn().unwrap_or_else(|| c.subject_dn()),
                    "issuer": c.issuer_cn().unwrap_or_else(|| c.issuer_dn()),
                    "notAfter": fmt_time(c.not_after()),
                    "expired": c.is_expired_at(std::time::SystemTime::now()),
                })
            })
            .collect(),
    )
}

pub struct DesktopUi {
    pub app: AppHandle,
    pub dialogs: Arc<Dialogs>,
}

impl DesktopUi {
    pub fn password(&self, title: &str, message: &str) -> Option<String> {
        let v = self.dialogs.ask(
            &self.app,
            json!({"kind": "password", "title": title, "message": message}),
            (420.0, 230.0),
        );
        v.as_str().map(str::to_string)
    }
}

impl Interaction for DesktopUi {
    fn select_certificate(
        &self,
        entries: &[KeyEntry],
        _allow_external: bool,
    ) -> Result<KeyEntry, ProtocolError> {
        let v = self.dialogs.ask(
            &self.app,
            json!({"kind": "certificates", "title": "Seleccione un certificado", "certificates": describe(entries)}),
            (640.0, 420.0),
        );
        v.as_u64()
            .and_then(|i| entries.get(i as usize).cloned())
            .ok_or_else(|| ProtocolError::new(errors::CANCELLED))
    }

    fn load_files(&self, req: &FileRequest) -> Result<Vec<(String, Vec<u8>)>, ProtocolError> {
        let mut d = self.app.dialog().file();
        if let Some(t) = &req.title {
            d = d.set_title(t);
        }
        if !req.extensions.is_empty() {
            let exts: Vec<&str> = req.extensions.iter().map(String::as_str).collect();
            d = d.add_filter(
                req.description.clone().unwrap_or_else(|| "Ficheros".into()),
                &exts,
            );
        }
        // Like the original (JFileChooser), start in the user's home, not the process cwd.
        d = match &req.current_dir {
            Some(dir) => d.set_directory(dir),
            None => d.set_directory(crate::install::home()),
        };
        let paths: Vec<std::path::PathBuf> = if req.multiple {
            d.blocking_pick_files()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|p| p.into_path().ok())
                .collect()
        } else {
            d.blocking_pick_file()
                .and_then(|p| p.into_path().ok())
                .into_iter()
                .collect()
        };
        if paths.is_empty() {
            return Err(ProtocolError::new(errors::CANCELLED));
        }
        paths
            .into_iter()
            .map(|p| {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                std::fs::read(&p)
                    .map(|d| (name, d))
                    .map_err(|e| ProtocolError::with_detail(errors::CANT_LOAD_FILE, e.to_string()))
            })
            .collect()
    }

    fn save_file(&self, req: &FileRequest, data: &[u8]) -> Result<(), ProtocolError> {
        let mut d = self.app.dialog().file();
        if let Some(t) = &req.title {
            d = d.set_title(t);
        }
        if let Some(n) = &req.filename {
            d = d.set_file_name(n);
        }
        if !req.extensions.is_empty() {
            let exts: Vec<&str> = req.extensions.iter().map(String::as_str).collect();
            d = d.add_filter(
                req.description.clone().unwrap_or_else(|| "Ficheros".into()),
                &exts,
            );
        }
        d = match &req.current_dir {
            Some(dir) => d.set_directory(dir),
            None => d.set_directory(crate::install::home()),
        };
        let path = d
            .blocking_save_file()
            .and_then(|p| p.into_path().ok())
            .ok_or_else(|| ProtocolError::new(errors::CANCELLED))?;
        std::fs::write(path, data)
            .map_err(|e| ProtocolError::with_detail(errors::CANT_SAVE_FILE, e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::time_fmt(0), "01/01/1970");
        assert_eq!(super::time_fmt(1_795_000_000), "18/11/2026");
    }
}
