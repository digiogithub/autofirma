//! Local WebSocket server used by AutoScript.js (`afirma://websocket`), protocol v3/v4.
//!
//! - TLS (`wss://127.0.0.1:<port>`), first free port of the list.
//! - `echo=-idsession=<ID>@EOF` -> `OK`; every message must carry the session id (v4).
//! - Operation messages are full `afirma://...` URLs. With `jvc > 3` they run in the
//!   background: the server answers `#wait` and the page polls `getresult?idsession=<ID>`.

use crate::dispatcher::{Channel, Dispatcher};
use crate::errors::{self, ProtocolError};
use crate::version::ProtocolVersion;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tungstenite::Message;

#[derive(Clone, Debug)]
pub struct WsConfig {
    pub ports: Vec<u16>,
    /// Session id from the launch URL; `None` disables the check (v3).
    pub session_id: Option<String>,
    pub version: ProtocolVersion,
    /// `jvc > 3`: operations run in the background (`#wait` / `getresult`).
    pub asynchronous: bool,
    /// Exit when no message arrives in this time after start (30 s in the original).
    pub first_message_timeout: Option<Duration>,
    /// Exit when the first client disconnects (original behaviour).
    pub exit_on_close: bool,
}

impl WsConfig {
    /// Builds the configuration from an `afirma://websocket?...` launch URL.
    pub fn from_launch_url(url: &str) -> Result<Self, ProtocolError> {
        let req = crate::url::parse(url)?;
        let ports: Vec<u16> = req
            .get("ports")
            .map(|p| {
                p.split(',')
                    .filter_map(|x| x.trim().trim_start_matches('-').parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        let ports = if ports.is_empty() { vec![63117] } else { ports };
        let jvc: u32 = req.get("jvc").and_then(|j| j.parse().ok()).unwrap_or(1);
        let version = req
            .get("v")
            .map(ProtocolVersion::parse)
            .unwrap_or(ProtocolVersion::V0)
            .with_jvc(jvc);
        if version.major != 3 && version.major != 4 {
            return Err(ProtocolError::new(errors::UNSUPPORTED_PROTOCOL_VERSION));
        }
        let session_id = req
            .get("idsession")
            .filter(|s| s.chars().all(|c| c.is_ascii_alphanumeric()))
            .map(str::to_string);
        Ok(Self {
            ports,
            session_id: if version.major >= 4 { session_id } else { None },
            version,
            asynchronous: jvc > 3,
            first_message_timeout: Some(Duration::from_secs(30)),
            exit_on_close: true,
        })
    }
}

/// Text after `idsession=` up to `&` or the end, without a trailing `@EOF`.
pub fn extract_session(msg: &str) -> Option<String> {
    let i = msg.find("idsession=")?;
    let rest = &msg[i + 10..];
    let end = rest.find('&').unwrap_or(rest.len());
    Some(rest[..end].trim_end_matches("@EOF").to_string())
}

pub struct WsServer {
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    cfg: WsConfig,
    dispatcher: Arc<Dispatcher>,
    results: Arc<Mutex<HashMap<String, Option<String>>>>,
    stop: Arc<AtomicBool>,
}

impl WsServer {
    /// Binds the first available port of the configuration on 127.0.0.1.
    pub fn bind(
        cfg: WsConfig,
        tls: Arc<rustls::ServerConfig>,
        dispatcher: Arc<Dispatcher>,
    ) -> std::io::Result<Self> {
        let mut last_err = None;
        for p in &cfg.ports {
            match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], *p))) {
                Ok(listener) => {
                    return Ok(Self {
                        listener,
                        tls,
                        cfg,
                        dispatcher,
                        results: Arc::new(Mutex::new(HashMap::new())),
                        stop: Arc::new(AtomicBool::new(false)),
                    })
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("sin puertos")))
    }

    pub fn port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Handle that stops the server from another thread.
    pub fn stopper(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// Serves until the stop flag is set, the first-message timeout expires or (with
    /// `exit_on_close`) the first client disconnects.
    pub fn run(self) -> std::io::Result<()> {
        self.listener.set_nonblocking(true)?;
        let started = Instant::now();
        let got_message = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        loop {
            if self.stop.load(Ordering::Relaxed) {
                break;
            }
            if let Some(t) = self.cfg.first_message_timeout {
                if !got_message.load(Ordering::Relaxed) && started.elapsed() > t {
                    break;
                }
            }
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    if !addr.ip().is_loopback()
                        || addr.ip() != std::net::IpAddr::from([127, 0, 0, 1])
                    {
                        continue;
                    }
                    let ctx = ConnCtx {
                        tls: self.tls.clone(),
                        cfg: self.cfg.clone(),
                        dispatcher: self.dispatcher.clone(),
                        results: self.results.clone(),
                        stop: self.stop.clone(),
                        got_message: got_message.clone(),
                    };
                    workers.push(std::thread::spawn(move || ctx.serve(stream)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => return Err(e),
            }
        }
        self.stop.store(true, Ordering::Relaxed);
        for w in workers {
            let _ = w.join();
        }
        Ok(())
    }
}

struct ConnCtx {
    tls: Arc<rustls::ServerConfig>,
    cfg: WsConfig,
    dispatcher: Arc<Dispatcher>,
    results: Arc<Mutex<HashMap<String, Option<String>>>>,
    stop: Arc<AtomicBool>,
    got_message: Arc<AtomicBool>,
}

impl ConnCtx {
    fn serve(self, stream: TcpStream) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let Ok(conn) = rustls::ServerConnection::new(self.tls.clone()) else {
            return;
        };
        let tls = rustls::StreamOwned::new(conn, stream);
        let Ok(mut ws) = tungstenite::accept(tls) else {
            return;
        };
        let mut idle_since = Instant::now();
        loop {
            if self.stop.load(Ordering::Relaxed) {
                let _ = ws.close(None);
                return;
            }
            match ws.read() {
                Ok(Message::Text(t)) => {
                    idle_since = Instant::now();
                    self.got_message.store(true, Ordering::Relaxed);
                    let reply = self.on_message(t.as_str());
                    if ws.send(Message::text(reply)).is_err() {
                        break;
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = ws.send(Message::Pong(p));
                }
                Ok(Message::Close(_)) => break,
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    // Connection lost timeout: 60 s (240 s while a batch may be running).
                    if idle_since.elapsed() > Duration::from_secs(240) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if self.cfg.exit_on_close {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn check_session(&self, msg: &str) -> Result<(), String> {
        match &self.cfg.session_id {
            Some(expected) if extract_session(msg).as_deref() != Some(expected.as_str()) => {
                Err(ProtocolError::new(errors::INVALID_SESSION_ID).wire(self.cfg.version))
            }
            _ => Ok(()),
        }
    }

    fn on_message(&self, msg: &str) -> String {
        if msg.starts_with("echo=") {
            return match self.check_session(msg) {
                Ok(()) => "OK".into(),
                Err(e) => e,
            };
        }
        if let Err(e) = self.check_session(msg) {
            return e;
        }
        let key = self.cfg.session_id.clone().unwrap_or_default();
        if msg.starts_with("getresult") {
            let mut r = self.results.lock().unwrap();
            return match r.get(&key) {
                Some(Some(_)) => r.remove(&key).flatten().unwrap_or_default(),
                _ => "#wait".into(),
            };
        }
        let url = msg.trim_end_matches("@EOF").to_string();
        if self.cfg.asynchronous {
            self.results.lock().unwrap().insert(key.clone(), None);
            let d = self.dispatcher.clone();
            let results = self.results.clone();
            let version = self.cfg.version;
            std::thread::spawn(move || {
                let out = d.handle(&url, Channel::Local, version);
                results.lock().unwrap().insert(key, Some(out));
            });
            "#wait".into()
        } else {
            self.dispatcher
                .handle(&url, Channel::Local, self.cfg.version)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_extraction() {
        assert_eq!(
            extract_session("echo=-idsession=abc123@EOF").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            extract_session("afirma://sign?op=sign&idsession=xyz&format=CAdES").as_deref(),
            Some("xyz")
        );
        let c = WsConfig::from_launch_url(
            "afirma://websocket?ports=50001,50002&v=4&jvc=4&idsession=abc",
        )
        .unwrap();
        assert_eq!(c.ports, vec![50001, 50002]);
        assert!(c.asynchronous);
        assert_eq!(c.version, ProtocolVersion::V4_1);
        assert!(WsConfig::from_launch_url("afirma://websocket?v=2").is_err());
    }
}
