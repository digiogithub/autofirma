//! Keystore selection by the names used in `keystore`/`ksb64` and `-store`
//! (`AOKeyStore` names and display names).

use crate::pkcs11::{self, Pkcs11Store};
use crate::pkcs12::Pkcs12Store;
use crate::KeyStore;
use afirma_core::{Error, Result};
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreKind {
    Pkcs12(PathBuf),
    Pkcs11(PathBuf),
    /// Shared NSS database (`SHARED_NSS`, Linux default).
    SharedNss,
    /// Firefox profile database (`MOZ_UNI`).
    Mozilla,
    Windows,
    Apple,
    Dnie,
}

impl StoreKind {
    /// Parses the store name; `None`/`default`/`auto` resolve to the OS default.
    pub fn parse(name: Option<&str>, lib: Option<&str>) -> Result<Self> {
        let n = name.unwrap_or("").trim().to_ascii_uppercase();
        let lib = lib.map(|l| PathBuf::from(l.trim()));
        Ok(match n.as_str() {
            "" | "DEFAULT" | "AUTO" | "SYSTEM" => Self::os_default(),
            "PKCS12" | "PKCS#12 / PFX" => Self::Pkcs12(
                lib.ok_or_else(|| Error::Keystore("falta la ruta del PKCS#12".into()))?,
            ),
            "PKCS11" | "PKCS#11" => Self::Pkcs11(
                lib.ok_or_else(|| Error::Keystore("falta la biblioteca PKCS#11".into()))?,
            ),
            "SHARED_NSS" | "NSS" => Self::SharedNss,
            "MOZ_UNI" | "MOZ_UNI_WITH_OS" | "MOZILLA" | "MOZILLA / FIREFOX (UNIFICADO)" => {
                Self::Mozilla
            }
            "WINDOWS" => Self::Windows,
            "APPLE" | "MAC" | "LLAVERO DE MAC" => Self::Apple,
            "DNIEJAVA" | "DNI" | "DNIE" => Self::Dnie,
            other => {
                return Err(Error::Keystore(format!(
                    "Tipo de almacen desconocido: {other}"
                )))
            }
        })
    }

    pub fn os_default() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Apple
        } else {
            Self::SharedNss
        }
    }

    pub fn needs_password(&self) -> bool {
        matches!(self, Self::Pkcs12(_) | Self::Pkcs11(_) | Self::Dnie)
    }
}

/// Firefox profile directories holding a `key4.db`.
pub fn firefox_profiles() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for base in [
        home.join(".mozilla/firefox"),
        home.join("snap/firefox/common/.mozilla/firefox"),
    ] {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                if e.path().join("key4.db").exists() {
                    out.push(e.path());
                }
            }
        }
    }
    out
}

/// Known PKCS#11 modules for DNIe and Spanish smart cards (OpenSC, FNMT).
pub fn dnie_module() -> Option<PathBuf> {
    [
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/opensc-pkcs11.so",
        "/usr/lib64/opensc-pkcs11.so",
        "/usr/lib/libpkcs11-dnie.so",
        "/usr/lib/libpkcs11-fnmtdnie.so",
        "/Library/OpenSC/lib/opensc-pkcs11.so",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

/// Opens a store. `password` is asked only for stores that need it.
pub fn open(
    kind: &StoreKind,
    password: &dyn Fn(&StoreKind) -> Option<String>,
) -> Result<Box<dyn KeyStore>> {
    match kind {
        StoreKind::Pkcs12(p) => {
            let pw = password(kind).ok_or(Error::Cancelled)?;
            Ok(Box::new(Pkcs12Store::open(p, &pw)?))
        }
        StoreKind::Pkcs11(lib) => Ok(Box::new(Pkcs11Store::open(lib, password(kind).as_deref())?)),
        StoreKind::Dnie => {
            let lib = dnie_module().ok_or_else(|| {
                Error::Keystore("No se encuentra el controlador PKCS#11 del DNIe (OpenSC)".into())
            })?;
            Ok(Box::new(Pkcs11Store::open(lib, password(kind).as_deref())?))
        }
        StoreKind::SharedNss | StoreKind::Mozilla => {
            let softokn = pkcs11::find_softokn()
                .ok_or_else(|| Error::Keystore("NSS (libsoftokn3) no esta instalado".into()))?;
            let dirs = if *kind == StoreKind::SharedNss {
                pkcs11::shared_nss_dirs()
            } else {
                firefox_profiles()
            };
            let dir = dirs
                .into_iter()
                .next()
                .ok_or_else(|| Error::Keystore("No se encuentra una base de datos NSS".into()))?;
            Ok(Box::new(Pkcs11Store::open_nss(softokn, dir, None)?))
        }
        StoreKind::Windows | StoreKind::Apple => Err(Error::Keystore(
            "El almacen del sistema operativo no esta disponible en esta plataforma".into(),
        )),
    }
}
