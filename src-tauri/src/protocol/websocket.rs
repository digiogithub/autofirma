use crate::commands::{cosign, keystore, sign};
use crate::error::{AppError, AppResult};
use crate::protocol::parser::{parse_message, Operation};
use serde::Serialize;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tungstenite::{accept, Message};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:43123";

#[derive(Debug, Clone, Serialize)]
pub struct WsBridgeStatus {
    pub running: bool,
    pub bind_addr: Option<String>,
    pub detail: String,
}

struct BridgeState {
    running: bool,
    bind_addr: Option<String>,
    stop_tx: Option<mpsc::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

impl BridgeState {
    fn new() -> Self {
        Self {
            running: false,
            bind_addr: None,
            stop_tx: None,
            join_handle: None,
        }
    }
}

static BRIDGE_STATE: OnceLock<Mutex<BridgeState>> = OnceLock::new();

fn bridge_state() -> &'static Mutex<BridgeState> {
    BRIDGE_STATE.get_or_init(|| Mutex::new(BridgeState::new()))
}

fn ensure_loopback(bind_addr: &str) -> AppResult<SocketAddr> {
    let addr = bind_addr.parse::<SocketAddr>().map_err(|e| {
        AppError::Validation(format!(
            "bind_addr inválido '{bind_addr}'. Formato esperado host:puerto: {e}"
        ))
    })?;

    if !addr.ip().is_loopback() || addr.ip().to_string() != "127.0.0.1" {
        return Err(AppError::Validation(
            "bind_addr debe usar loopback IPv4 127.0.0.1".to_string(),
        ));
    }

    Ok(addr)
}

fn ws_ok<T: Serialize>(result: T) -> String {
    serde_json::json!({
        "ok": true,
        "result": result,
    })
    .to_string()
}

fn ws_error(error: AppError) -> String {
    serde_json::json!({
        "ok": false,
        "error": error,
    })
    .to_string()
}

fn handle_operation(raw: &str) -> AppResult<serde_json::Value> {
    let parsed = parse_message(raw)?;

    match parsed.operation {
        Operation::Sign => {
            let req = serde_json::from_value(parsed.payload)
                .map_err(|e| AppError::Protocol(format!("payload inválido para sign: {e}")))?;
            let result = sign::sign_cades_impl(req)?;
            serde_json::to_value(result)
                .map_err(|e| AppError::Internal(format!("respuesta sign no serializable: {e}")))
        }
        Operation::Cosign => {
            let req = serde_json::from_value(parsed.payload)
                .map_err(|e| AppError::Protocol(format!("payload inválido para cosign: {e}")))?;
            let result = cosign::cosign_cades_impl(req)?;
            serde_json::to_value(result).map_err(|e| {
                AppError::Internal(format!("respuesta cosign no serializable: {e}"))
            })
        }
        Operation::SignPdf => {
            let req = serde_json::from_value(parsed.payload)
                .map_err(|e| AppError::Protocol(format!("payload inválido para sign_pdf: {e}")))?;
            let result = sign::sign_pdf_impl(req)?;
            serde_json::to_value(result)
                .map_err(|e| AppError::Internal(format!("respuesta sign_pdf no serializable: {e}")))
        }
        Operation::CosignPdf => {
            let req = serde_json::from_value(parsed.payload).map_err(|e| {
                AppError::Protocol(format!("payload inválido para cosign_pdf: {e}"))
            })?;
            let result = cosign::cosign_pdf_impl(req)?;
            serde_json::to_value(result).map_err(|e| {
                AppError::Internal(format!("respuesta cosign_pdf no serializable: {e}"))
            })
        }
        Operation::InspectPkcs12 => {
            let req = serde_json::from_value(parsed.payload).map_err(|e| {
                AppError::Protocol(format!("payload inválido para inspect_pkcs12: {e}"))
            })?;
            let result = keystore::inspect_pkcs12_impl(req)?;
            serde_json::to_value(result).map_err(|e| {
                AppError::Internal(format!(
                    "respuesta inspect_pkcs12 no serializable: {e}"
                ))
            })
        }
    }
}

fn handle_client(stream: TcpStream) {
    let mut ws = match accept(stream) {
        Ok(ws) => ws,
        Err(e) => {
            eprintln!("ws bridge: handshake fallido: {e}");
            return;
        }
    };

    loop {
        let msg = match ws.read() {
            Ok(msg) => msg,
            Err(e) => {
                eprintln!("ws bridge: lectura fallida: {e}");
                break;
            }
        };

        match msg {
            Message::Text(text) => {
                let reply = match handle_operation(&text) {
                    Ok(result) => ws_ok(result),
                    Err(err) => ws_error(err),
                };

                if let Err(e) = ws.send(Message::Text(reply.into())) {
                    eprintln!("ws bridge: envío fallido: {e}");
                    break;
                }
            }
            Message::Binary(_) => {
                let reply = ws_error(AppError::Protocol(
                    "mensaje binario no soportado: use JSON de texto".to_string(),
                ));
                if let Err(e) = ws.send(Message::Text(reply.into())) {
                    eprintln!("ws bridge: envío de error fallido: {e}");
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Ping(payload) => {
                if let Err(e) = ws.send(Message::Pong(payload)) {
                    eprintln!("ws bridge: pong fallido: {e}");
                    break;
                }
            }
            Message::Pong(_) => {}
            Message::Frame(_) => {}
        }
    }
}

pub fn start_ws_bridge(bind_addr: Option<&str>) -> AppResult<WsBridgeStatus> {
    let bind_addr = bind_addr.unwrap_or(DEFAULT_BIND_ADDR).trim();
    let parsed_addr = ensure_loopback(bind_addr)?;

    let listener = TcpListener::bind(parsed_addr).map_err(|e| {
        AppError::Protocol(format!(
            "no se pudo iniciar WebSocket bridge en {bind_addr}: {e}"
        ))
    })?;

    listener
        .set_nonblocking(true)
        .map_err(|e| AppError::Internal(format!("no se pudo configurar listener nonblocking: {e}")))?;

    let (stop_tx, stop_rx) = mpsc::channel::<()>();

    let mut state = bridge_state()
        .lock()
        .map_err(|_| AppError::Internal("estado del bridge bloqueado".to_string()))?;

    if state.running {
        return Ok(WsBridgeStatus {
            running: true,
            bind_addr: state.bind_addr.clone(),
            detail: "El bridge ya estaba en ejecución".to_string(),
        });
    }

    let bind_label = parsed_addr.to_string();
    let join_handle = thread::spawn(move || {
        let poll_interval = Duration::from_millis(75);

        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }

            match listener.accept() {
                Ok((stream, _peer)) => {
                    thread::spawn(move || handle_client(stream));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(poll_interval);
                }
                Err(e) => {
                    eprintln!("ws bridge: error aceptando conexión: {e}");
                    thread::sleep(poll_interval);
                }
            }
        }
    });

    state.running = true;
    state.bind_addr = Some(bind_label.clone());
    state.stop_tx = Some(stop_tx);
    state.join_handle = Some(join_handle);

    Ok(WsBridgeStatus {
        running: true,
        bind_addr: Some(bind_label),
        detail: "WebSocket bridge iniciado".to_string(),
    })
}

pub fn stop_ws_bridge() -> AppResult<WsBridgeStatus> {
    let mut state = bridge_state()
        .lock()
        .map_err(|_| AppError::Internal("estado del bridge bloqueado".to_string()))?;

    if !state.running {
        return Ok(WsBridgeStatus {
            running: false,
            bind_addr: None,
            detail: "El bridge ya estaba detenido".to_string(),
        });
    }

    let bind_addr = state.bind_addr.clone();
    if let Some(stop_tx) = state.stop_tx.take() {
        let _ = stop_tx.send(());
    }

    if let Some(join_handle) = state.join_handle.take() {
        let _ = join_handle.join();
    }

    state.running = false;
    state.bind_addr = None;

    Ok(WsBridgeStatus {
        running: false,
        bind_addr,
        detail: "WebSocket bridge detenido (las conexiones cliente ya abiertas pueden tardar en cerrarse)"
            .to_string(),
    })
}

pub fn get_ws_bridge_status() -> AppResult<WsBridgeStatus> {
    let state = bridge_state()
        .lock()
        .map_err(|_| AppError::Internal("estado del bridge bloqueado".to_string()))?;

    Ok(WsBridgeStatus {
        running: state.running,
        bind_addr: state.bind_addr.clone(),
        detail: if state.running {
            "WebSocket bridge en ejecución".to_string()
        } else {
            "WebSocket bridge detenido".to_string()
        },
    })
}
