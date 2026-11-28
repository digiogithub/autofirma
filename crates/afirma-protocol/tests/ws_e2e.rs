mod support;

use afirma_core::{b64, Properties};
use afirma_protocol::dispatcher::Dispatcher;
use afirma_protocol::tls::Identity;
use afirma_protocol::ws::{WsConfig, WsServer};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;
use support::{TestStores, TestUi};
use tungstenite::Message;

type Ws = tungstenite::WebSocket<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>;

fn connect(port: u16, ca_pem: &str) -> Ws {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let tls = rustls::StreamOwned::new(conn, tcp);
    let (ws, _) = tungstenite::client(format!("wss://127.0.0.1:{port}"), tls).unwrap();
    ws
}

fn send(ws: &mut Ws, msg: &str) -> String {
    ws.send(Message::text(msg)).unwrap();
    match ws.read().unwrap() {
        Message::Text(t) => t.to_string(),
        other => panic!("unexpected {other:?}"),
    }
}

fn start(jvc: u32) -> (u16, String, std::thread::JoinHandle<()>) {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::load_or_create(dir.path()).unwrap();
    let mut cfg = WsConfig::from_launch_url(&format!(
        "afirma://websocket?ports=0&v=4&jvc={jvc}&idsession=SESSION123"
    ))
    .unwrap();
    cfg.first_message_timeout = Some(Duration::from_secs(20));
    let d = Arc::new(Dispatcher::new(
        Arc::new(TestUi::default()),
        Arc::new(TestStores),
    ));
    let server = WsServer::bind(cfg, id.server_config().unwrap(), d).unwrap();
    let port = server.port();
    let h = std::thread::spawn(move || server.run().unwrap());
    (port, id.ca_pem, h)
}

fn sign_url(data: &[u8], props: &str) -> String {
    format!(
        "afirma://sign?op=sign&idsession=SESSION123&algorithm=SHA512withRSA&format=CAdES&properties={}&dat={}",
        b64::encode_url(props.as_bytes()),
        b64::encode_url(data)
    )
}

#[test]
fn autoscript_like_async_sign() {
    let (port, ca, h) = start(4);
    let mut ws = connect(port, &ca);
    assert_eq!(send(&mut ws, "echo=-idsession=SESSION123@EOF"), "OK");
    let data = b"datos a firmar desde la web";
    assert_eq!(
        send(&mut ws, &sign_url(data, "mode=implicit\nheadless=true")),
        "#wait"
    );
    let mut result = String::new();
    for _ in 0..100 {
        result = send(&mut ws, "getresult?idsession=SESSION123");
        if result != "#wait" {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let parts: Vec<&str> = result.split('|').collect();
    assert_eq!(parts.len(), 2, "{result}");
    let cert = b64::decode(parts[0]).unwrap();
    let sig = b64::decode(parts[1]).unwrap();
    afirma_core::Certificate::from_der(&cert).unwrap();
    let report = afirma_signers::verify::verify_cades(&sig, None).unwrap();
    assert!(report
        .iter()
        .all(|s| s.validity == afirma_signers::verify::Validity::Valid));
    // Wrong session id.
    assert_eq!(
        send(&mut ws, "echo=-idsession=OTHER@EOF"),
        "err-00:=AF620010 - El identificador de sesion del websocket es incorrecto"
    );
    // Errors use the AF format with protocol 4.1.
    let bad = send(
        &mut ws,
        "afirma://sign?op=sign&idsession=SESSION123&algorithm=SHA512withRSA&dat=aGVsbG8=",
    );
    assert_eq!(bad, "#wait");
    let mut r = String::new();
    for _ in 0..50 {
        r = send(&mut ws, "getresult?idsession=SESSION123");
        if r != "#wait" {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(r.starts_with("err-00:=AF600104"), "{r}");
    ws.close(None).unwrap();
    let _ = ws.read();
    h.join().unwrap();
}

#[test]
fn sync_mode_and_selectcert() {
    let (port, ca, h) = start(3);
    let mut ws = connect(port, &ca);
    assert_eq!(send(&mut ws, "echo=-idsession=SESSION123@EOF"), "OK");
    let props = b64::encode_url(Properties::parse("headless=true").store().as_bytes());
    let r = send(
        &mut ws,
        &format!("afirma://selectcert?op=selectcert&idsession=SESSION123&properties={props}"),
    );
    afirma_core::Certificate::from_der(&b64::decode(&r).unwrap()).unwrap();
    ws.close(None).unwrap();
    let _ = ws.read();
    h.join().unwrap();
}
