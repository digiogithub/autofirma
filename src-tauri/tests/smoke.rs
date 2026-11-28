//! Smoke test of the protocol mode: launches the binary like a browser would
//! (`autofirma-desktop afirma://websocket?...`) and talks to it over wss.
//! Needs a display: run with `AFIRMA_DESKTOP_SMOKE=1 xvfb-run cargo test -p autofirma-desktop`.

use std::net::TcpStream;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tungstenite::Message;

#[test]
fn websocket_protocol_mode() {
    if std::env::var("AFIRMA_DESKTOP_SMOKE").is_err() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let port = 52_000 + (std::process::id() % 1000) as u16;
    let mut child = Command::new(env!("CARGO_BIN_EXE_autofirma-desktop"))
        .arg(format!(
            "afirma://websocket?ports={port}&v=4&jvc=4&idsession=SMOKE1"
        ))
        .env("HOME", home.path())
        .spawn()
        .unwrap();
    let ca_path = home.path().join(".afirma/Autofirma/Autofirma_ROOT.pem");
    let start = Instant::now();
    let tcp = loop {
        if let (true, Ok(s)) = (ca_path.exists(), TcpStream::connect(("127.0.0.1", port))) {
            break s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "server did not start"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let ca = std::fs::read_to_string(&ca_path).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let conn = rustls::ClientConnection::new(
        Arc::new(cfg),
        rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
    )
    .unwrap();
    let (mut ws, _) = tungstenite::client(
        format!("wss://127.0.0.1:{port}"),
        rustls::StreamOwned::new(conn, tcp),
    )
    .unwrap();
    ws.send(Message::text("echo=-idsession=SMOKE1@EOF"))
        .unwrap();
    assert_eq!(ws.read().unwrap().to_text().unwrap(), "OK");
    // No NSS database in the temporary HOME: the operation fails with a keystore error.
    ws.send(Message::text(
        "afirma://selectcert?op=selectcert&idsession=SMOKE1",
    ))
    .unwrap();
    assert_eq!(ws.read().unwrap().to_text().unwrap(), "#wait");
    let mut r = String::from("#wait");
    for _ in 0..50 {
        ws.send(Message::text("getresult?idsession=SMOKE1"))
            .unwrap();
        r = ws.read().unwrap().to_text().unwrap().to_string();
        if r != "#wait" {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(r.starts_with("err-00:=AF"), "{r}");
    ws.close(None).unwrap();
    let _ = ws.read();
    // Closing the only client ends the process, like the original.
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "app did not exit"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
