//! Per-user installation (the role of `AutofirmaConfigurador`): local TLS identity and
//! trust of its CA so browsers accept `wss://127.0.0.1`, plus the `afirma://` handler.
//!
//! - Linux: CA in the NSS databases (Chrome/Chromium, Firefox profiles), desktop entry.
//! - Windows: CA in the user's `Root` store (`certutil -user -addstore`); the installer
//!   registers `afirma://`.
//! - macOS: CA trusted in the login keychain (`security add-trusted-cert`); `Info.plist`
//!   registers `afirma://`.
//! - Firefox on Windows/macOS: `security.enterprise_roots.enabled` (uses the OS store).

use afirma_protocol::tls::Identity;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const CERT_NICK: &str = "SocketAutoFirma";

pub const CA_NAME: &str = "Autofirma ROOT";

/// Application data directory (`~/.afirma/Autofirma` like the original on Linux).
pub fn app_dir(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Autofirma")
    } else if cfg!(target_os = "windows") {
        home.join("AppData/Roaming/Autofirma")
    } else {
        home.join(".afirma/Autofirma")
    }
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Firefox profile directories on Windows/macOS.
fn firefox_profiles_os(home: &Path) -> Vec<PathBuf> {
    let base = if cfg!(target_os = "windows") {
        home.join("AppData/Roaming/Mozilla/Firefox/Profiles")
    } else {
        home.join("Library/Application Support/Firefox/Profiles")
    };
    std::fs::read_dir(base)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default()
}

fn enable_firefox_enterprise_roots(home: &Path, lines: &mut Vec<String>) {
    for profile in firefox_profiles_os(home) {
        let user_js = profile.join("user.js");
        let existing = std::fs::read_to_string(&user_js).unwrap_or_default();
        if !existing.contains("security.enterprise_roots.enabled") {
            let pref = "user_pref(\"security.enterprise_roots.enabled\", true);\n";
            if std::fs::write(&user_js, format!("{existing}{pref}")).is_ok() {
                lines.push(format!(
                    "Firefox usa el almacen del sistema ({})",
                    profile.display()
                ));
            }
        }
    }
}

/// Trusts the CA in the operating system store (Windows / macOS).
fn trust_in_os_store(home: &Path, ca: &Path, lines: &mut Vec<String>) {
    let out = if cfg!(target_os = "windows") {
        Command::new("certutil")
            .args(["-user", "-f", "-addstore", "Root"])
            .arg(ca)
            .output()
    } else {
        let keychain = home.join("Library/Keychains/login.keychain-db");
        Command::new("security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
            .arg(keychain)
            .arg(ca)
            .output()
    };
    match out {
        Ok(o) if o.status.success() => {
            lines.push("CA de confianza en el almacen del sistema".into())
        }
        Ok(o) => lines.push(format!(
            "ERROR anadiendo la CA al sistema: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => lines.push(format!("ERROR anadiendo la CA al sistema: {e}")),
    }
    enable_firefox_enterprise_roots(home, lines);
}

fn untrust_in_os_store(home: &Path, lines: &mut Vec<String>) {
    let _ = home;
    let r = if cfg!(target_os = "windows") {
        Command::new("certutil")
            .args(["-user", "-delstore", "Root", CA_NAME])
            .output()
    } else {
        Command::new("security")
            .args(["delete-certificate", "-c", CA_NAME])
            .output()
    };
    if r.is_ok_and(|o| o.status.success()) {
        lines.push("CA retirada del almacen del sistema".into());
    }
}

/// NSS databases to trust the CA in: shared DB (Chrome/Chromium) and Firefox profiles.
pub fn nss_databases(home: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut v = Vec::new();
    for d in [
        home.join(".pki/nssdb"),
        home.join("snap/chromium/current/.pki/nssdb"),
    ] {
        if d.join("cert9.db").exists() {
            v.push((d, "TCP,TCP,TCP"));
        }
    }
    for base in [
        home.join(".mozilla/firefox"),
        home.join("snap/firefox/common/.mozilla/firefox"),
    ] {
        if let Ok(rd) = std::fs::read_dir(base) {
            for e in rd.flatten() {
                if e.path().join("cert9.db").exists() {
                    v.push((e.path(), "C,,"));
                }
            }
        }
    }
    v
}

pub struct Report {
    pub lines: Vec<String>,
}

/// Installs for the user owning `home`. `exe` is the path registered as URL handler.
pub fn install(home: &Path, exe: &Path) -> Report {
    let mut lines = Vec::new();
    let dir = app_dir(home);
    match Identity::load_or_create(&dir) {
        Ok(_) => lines.push(format!("Certificados locales en {}", dir.display())),
        Err(e) => lines.push(format!("ERROR generando certificados: {e}")),
    }
    let ca = Identity::ca_path(&dir);
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        trust_in_os_store(home, &ca, &mut lines);
        return Report { lines };
    }
    for (db, trust) in nss_databases(home) {
        let db_arg = format!("sql:{}", db.display());
        let _ = Command::new("certutil")
            .args(["-D", "-d", &db_arg, "-n", CERT_NICK])
            .output();
        let r = Command::new("certutil")
            .args([
                "-A", "-d", &db_arg, "-n", CERT_NICK, "-t", trust, "-a", "-i",
            ])
            .arg(&ca)
            .output();
        match r {
            Ok(o) if o.status.success() => {
                lines.push(format!("CA de confianza en {}", db.display()))
            }
            Ok(o) => lines.push(format!(
                "ERROR en {}: {}",
                db.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => lines.push(format!("ERROR certutil no disponible: {e}")),
        }
        if trust == "C,," {
            // Firefox: open afirma:// links without asking.
            let user_js = db.join("user.js");
            let prefs = "user_pref(\"network.protocol-handler.expose.afirma\", false);\n\
                         user_pref(\"network.protocol-handler.external.afirma\", true);\n\
                         user_pref(\"network.protocol-handler.warn-external.afirma\", false);\n";
            let existing = std::fs::read_to_string(&user_js).unwrap_or_default();
            if !existing.contains("protocol-handler.external.afirma") {
                let _ = std::fs::write(&user_js, format!("{existing}{prefs}"));
            }
        }
    }
    if cfg!(target_os = "linux") {
        let apps = home.join(".local/share/applications");
        let _ = std::fs::create_dir_all(&apps);
        let desktop = apps.join("autofirma-desktop.desktop");
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=Autofirma\nExec={} %u\nTerminal=false\nCategories=Office;Utility;\nMimeType=x-scheme-handler/afirma;\n",
            exe.display()
        );
        match std::fs::write(&desktop, content) {
            Ok(()) => {
                let _ = Command::new("xdg-mime")
                    .args([
                        "default",
                        "autofirma-desktop.desktop",
                        "x-scheme-handler/afirma",
                    ])
                    .output();
                lines.push(format!(
                    "Manejador afirma:// registrado ({})",
                    desktop.display()
                ));
            }
            Err(e) => lines.push(format!("ERROR registrando afirma://: {e}")),
        }
    }
    Report { lines }
}

pub fn uninstall(home: &Path) -> Report {
    let mut lines = Vec::new();
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        untrust_in_os_store(home, &mut lines);
        return Report { lines };
    }
    for (db, _) in nss_databases(home) {
        let db_arg = format!("sql:{}", db.display());
        let _ = Command::new("certutil")
            .args(["-D", "-d", &db_arg, "-n", CERT_NICK])
            .output();
        lines.push(format!("CA retirada de {}", db.display()));
    }
    let desktop = home.join(".local/share/applications/autofirma-desktop.desktop");
    if std::fs::remove_file(&desktop).is_ok() {
        lines.push("Manejador afirma:// eliminado".into());
    }
    Report { lines }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the installer against a fake home with its own NSS database.
    #[test]
    fn installs_into_fake_home() {
        if Command::new("certutil").arg("-H").output().is_err() {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let db = home.path().join(".pki/nssdb");
        std::fs::create_dir_all(&db).unwrap();
        assert!(Command::new("certutil")
            .args([
                "-N",
                "-d",
                &format!("sql:{}", db.display()),
                "--empty-password"
            ])
            .status()
            .unwrap()
            .success());
        let r = install(home.path(), Path::new("/usr/bin/autofirma-desktop"));
        assert!(
            r.lines
                .iter()
                .all(|l| !l.starts_with("ERROR certutil") && !l.contains("generando")),
            "{:?}",
            r.lines
        );
        let out = Command::new("certutil")
            .args(["-L", "-d", &format!("sql:{}", db.display())])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains(CERT_NICK));
        assert!(app_dir(home.path())
            .join(afirma_protocol::tls::CA_FILE)
            .exists());
    }
}
