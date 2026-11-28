//! Intermediate server: `StorageService` (op=put) and `RetrieveService` (op=get).

use crate::forms;
use crate::Shared;
use std::collections::HashMap;
use std::time::SystemTime;

fn err(code: &str) -> String {
    let msg = match code {
        "ERR-00" => "No se ha indicado código de operación",
        "ERR-01" => "Código de operación no soportado",
        "ERR-02" => "No se han proporcionado los datos de la operación",
        "ERR-05" => "No se ha proporcionado un identificador para los datos",
        "ERR-06" => "El identificador para los datos es inválido",
        "ERR-07" => "Los datos solicitados o enviados son inválidos",
        "ERR-18" => "No se ha podido enviar la firma generada a la Web de origen",
        "ERR-20" => "No se ha indicado la versión de la sintaxis de la operación",
        _ => "Error genérico",
    };
    format!("{code}:={msg}")
}

fn valid_id(id: &str) -> bool {
    !id.contains(['.', '/', '\\'])
}

fn purge(shared: &Shared) {
    if shared.cfg.debug {
        return;
    }
    let Ok(rd) = std::fs::read_dir(&shared.cfg.storage_dir) else {
        return;
    };
    let now = SystemTime::now();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with(crate::STORAGE_PREFIX) {
            continue;
        }
        if let Ok(m) = e.metadata() {
            if m.modified()
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > shared.cfg.storage_exp)
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

fn path(shared: &Shared, id: &str) -> std::path::PathBuf {
    shared
        .cfg
        .storage_dir
        .join(format!("{}{id}", crate::STORAGE_PREFIX))
}

/// Returns (body, append newline).
pub fn store(shared: &Shared, params: HashMap<String, String>, is_get: bool) -> (String, bool) {
    let get = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let Some(op) = get("op") else {
        return (err("ERR-00"), true);
    };
    if is_get && op == "check" {
        return ("OK".into(), true);
    }
    if get("v").is_none() {
        return (err("ERR-20"), true);
    }
    if !op.eq_ignore_ascii_case("put") {
        return (err("ERR-01"), true);
    }
    let Some(id) = get("id") else {
        return (err("ERR-05"), true);
    };
    if !valid_id(id) {
        return (err("ERR-06"), true);
    }
    let content = match get("dat") {
        None => err("ERR-02"),
        Some(d) => {
            let d = if is_get {
                d.to_string()
            } else {
                forms::url_decode(d)
            };
            if !shared.cfg.debug
                && shared.cfg.storage_max_size > 0
                && d.len() > shared.cfg.storage_max_size
            {
                err("ERR-07")
            } else {
                d
            }
        }
    };
    let r = std::fs::write(path(shared, id), content);
    purge(shared);
    match r {
        Ok(()) => ("OK".into(), false),
        Err(_) => (err("ERR-18"), true),
    }
}

pub fn retrieve(shared: &Shared, params: HashMap<String, String>) -> (String, bool) {
    let get = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let Some(op) = get("op") else {
        return (err("ERR-00"), true);
    };
    if op == "check" {
        return ("OK".into(), true);
    }
    if get("v").is_none() {
        return (err("ERR-20"), true);
    }
    if !op.eq_ignore_ascii_case("get") {
        return (err("ERR-01"), true);
    }
    let Some(id) = get("id") else {
        return (err("ERR-05"), true);
    };
    if !valid_id(id) {
        return (err("ERR-06"), true);
    }
    let p = path(shared, id);
    let expired = std::fs::symlink_metadata(&p)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|m| m.modified().ok())
        .map(|t| {
            !shared.cfg.debug
                && SystemTime::now().duration_since(t).unwrap_or_default() > shared.cfg.storage_exp
        });
    match expired {
        None => (err("ERR-06"), true),
        Some(true) => {
            let _ = std::fs::remove_file(&p);
            (err("ERR-06"), true)
        }
        Some(false) => match std::fs::read_to_string(&p) {
            Ok(c) => {
                if !shared.cfg.debug {
                    let _ = std::fs::remove_file(&p);
                }
                (c, true)
            }
            Err(_) => (err("ERR-07"), true),
        },
    }
}
