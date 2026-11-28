//! `autofirma-server`: HTTP services compatible with the original server modules.
//!
//! | Path (with and without the original WAR context) | Original servlet |
//! |---|---|
//! | `/afirma-server-triphase-signer/SignatureService` | triphase `SignatureService` |
//! | `/afirma-server-triphase-signer/presign`, `/postsign` | JSON batch |
//! | `/afirma-server-triphase-signer/version` | `VersionService` |
//! | `/afirma-signature-storage/StorageService` | intermediate storage |
//! | `/afirma-signature-retriever/RetrieveService` | intermediate retrieval |

mod config;
mod forms;
mod storage;
mod triphase;

use afirma_batch::batch::{Batch, BatchServer};
use afirma_batch::TriphaseData;
use afirma_core::{b64, Certificate};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use std::sync::Arc;

pub const STORAGE_PREFIX: &str = "afirma-";
pub const VERSION: &str = concat!("autofirma-server ", env!("CARGO_PKG_VERSION"));

pub struct Shared {
    pub cfg: config::Config,
}

type St = State<Arc<Shared>>;

fn text(shared: &Shared, status: StatusCode, body: String, content_type: &str) -> Response {
    let mut r = (status, body).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).unwrap(),
    );
    if let Ok(v) = HeaderValue::from_str(&shared.cfg.allow_origin) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    r
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("worker panicked")
}

async fn signature_service(State(s): St, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).into_owned();
    let s2 = s.clone();
    let reply = blocking(move || triphase::handle(&s2, &body)).await;
    let out = match reply {
        triphase::Reply::Text(t) => t,
        triphase::Reply::Line(t) => format!("{t}\n"),
    };
    text(&s, StatusCode::OK, out, "text/plain;charset=utf-8")
}

fn decode_certs(p: Option<&String>) -> Result<Vec<Certificate>, String> {
    let p = p
        .filter(|v| !v.is_empty())
        .ok_or("No se ha recibido la cadena de certificados del firmante en el parametro certs")?;
    p.split(';')
        .map(|c| {
            b64::decode(c)
                .map_err(|e| e.to_string())
                .and_then(|d| Certificate::from_der(&d).map_err(|e| e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("La cadena de certificados del firmante es invalida: {e}"))
}

fn parse_batch(shared: &Shared, p: Option<&String>) -> Result<Batch, (StatusCode, String)> {
    let bad = |m: String| (StatusCode::BAD_REQUEST, m);
    let j = p.filter(|v| !v.is_empty()).ok_or_else(|| {
        bad("No se ha recibido una definicion de lote en el parametro json".into())
    })?;
    let raw = b64::decode(j).map_err(|e| bad(format!("La definicion de lote es invalida: {e}")))?;
    Batch::parse(&raw, shared.cfg.limits).map_err(|e| match e {
        afirma_core::Error::InvalidParameter(m) if m == "LIMIT" => {
            bad("El lote de firma no cumple con los requisitos establecidos en servidor".into())
        }
        e => bad(format!("La definicion de lote es invalida: {e}")),
    })
}

async fn presign(State(s): St, method: Method, uri: Uri, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).into_owned();
    let s2 = s.clone();
    let res = blocking(move || -> Result<String, (StatusCode, String)> {
        let p = forms::batch_params(&method, uri.query(), &body)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let batch = parse_batch(&s2, p.get("json"))?;
        let chain = decode_certs(p.get("certs")).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let server = BatchServer {
            docs: s2.cfg.docs.as_ref(),
            hmac_key: s2.cfg.verification_key.as_deref(),
            concurrent: s2.cfg.concurrent,
            max_concurrent: s2.cfg.concurrent_max_signs,
        };
        server
            .presign(&batch, &chain)
            .map(|v| v.to_string())
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Error en el preproceso del lote: {e}"),
                )
            })
    })
    .await;
    match res {
        Ok(json) => text(&s, StatusCode::OK, json, "application/json;charset=UTF-8"),
        Err((st, m)) => text(&s, st, m, "text/plain;charset=utf-8"),
    }
}

async fn postsign(State(s): St, method: Method, uri: Uri, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).into_owned();
    let s2 = s.clone();
    let res = blocking(move || -> Result<String, (StatusCode, String)> {
        let p = forms::batch_params(&method, uri.query(), &body)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let batch = parse_batch(&s2, p.get("json"))?;
        let chain = decode_certs(p.get("certs")).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let td_b64 = p.get("tridata").filter(|v| !v.is_empty()).ok_or((
            StatusCode::BAD_REQUEST,
            "No se ha recibido el resultado de las firmas cliente en el parametro tridata"
                .to_string(),
        ))?;
        let td = b64::decode(td_b64)
            .ok()
            .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
            .ok_or_else(|| "JSON no valido".to_string())
            .and_then(|v| TriphaseData::from_json(&v).map_err(|e| e.to_string()))
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("El JSON de firmas cliente es invalido: {e}"),
                )
            })?;
        let server = BatchServer {
            docs: s2.cfg.docs.as_ref(),
            hmac_key: s2.cfg.verification_key.as_deref(),
            concurrent: s2.cfg.concurrent,
            max_concurrent: s2.cfg.concurrent_max_signs,
        };
        server.postsign(&batch, &chain, &td).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Error en el postproceso del lote: {e}"),
            )
        })
    })
    .await;
    match res {
        Ok(json) => text(&s, StatusCode::OK, json, "application/json;charset=UTF-8"),
        Err((st, m)) => text(&s, st, m, "text/plain;charset=utf-8"),
    }
}

async fn version(method: Method) -> Response {
    if method != Method::GET {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    VERSION.into_response()
}

fn storage_params(
    method: &Method,
    uri: &Uri,
    body: &str,
) -> (std::collections::HashMap<String, String>, bool) {
    if method == Method::GET {
        (forms::parse(uri.query().unwrap_or(""), true), true)
    } else {
        (forms::parse(body, false), false)
    }
}

async fn storage_service(State(s): St, method: Method, uri: Uri, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).into_owned();
    let (p, is_get) = storage_params(&method, &uri, &body);
    let s2 = s.clone();
    let (out, nl) = blocking(move || storage::store(&s2, p, is_get)).await;
    let mut r = text(
        &s,
        StatusCode::OK,
        if nl { format!("{out}\n") } else { out },
        "text/plain;charset=utf-8",
    );
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

async fn retrieve_service(State(s): St, method: Method, uri: Uri, body: Bytes) -> Response {
    let body = String::from_utf8_lossy(&body).into_owned();
    // RetrieveService uses getParameter: query and form body, both decoded.
    let mut p = forms::parse(uri.query().unwrap_or(""), true);
    if method != Method::GET {
        p.extend(forms::parse(&body, true));
    }
    let s2 = s.clone();
    let (out, nl) = blocking(move || storage::retrieve(&s2, p)).await;
    let mut r = text(
        &s,
        StatusCode::OK,
        if nl { format!("{out}\n") } else { out },
        "text/plain;charset=utf-8",
    );
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

pub fn router(shared: Arc<Shared>) -> Router {
    let mut r = Router::new();
    for prefix in ["", "/afirma-server-triphase-signer"] {
        r = r
            .route(
                &format!("{prefix}/SignatureService"),
                any(signature_service),
            )
            .route(&format!("{prefix}/presign"), any(presign))
            .route(&format!("{prefix}/postsign"), any(postsign))
            .route(&format!("{prefix}/version"), any(version));
    }
    for prefix in ["", "/afirma-signature-storage"] {
        r = r.route(&format!("{prefix}/StorageService"), any(storage_service));
    }
    for prefix in ["", "/afirma-signature-retriever"] {
        r = r.route(&format!("{prefix}/RetrieveService"), any(retrieve_service));
    }
    r.with_state(shared)
}

fn usage() -> ! {
    eprintln!("Uso: autofirma-server [--listen 0.0.0.0:8080] [--config-dir DIR]");
    std::process::exit(2)
}

#[tokio::main]
async fn main() {
    let mut listen = std::env::var("AFIRMA_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let mut config_dir = std::env::var_os("AFIRMA_CONFIG_PATH")
        .or_else(|| std::env::var_os("CLIENTEAFIRMA_CONFIG_PATH"))
        .map(std::path::PathBuf::from);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => listen = args.next().unwrap_or_else(|| usage()),
            "--config-dir" => config_dir = Some(args.next().unwrap_or_else(|| usage()).into()),
            "--version" => {
                println!("{VERSION}");
                return;
            }
            _ => usage(),
        }
    }
    let cfg = match config::Config::load(config_dir.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuracion no valida: {e}");
            std::process::exit(1);
        }
    };
    let shared = Arc::new(Shared { cfg });
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| {
            eprintln!("No se puede escuchar en {listen}: {e}");
            std::process::exit(1)
        });
    eprintln!("{VERSION} escuchando en {listen}");
    axum::serve(listener, router(shared))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .unwrap();
}
