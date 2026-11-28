//! PKCS#11 keystores: any module (OpenSC for DNIe/smartcards, HSMs) and NSS softokn
//! databases (`~/.pki/nssdb`, Firefox profiles), like `SHARED_NSS`/`MOZ_UNI` in the original.

use crate::{KeyEntry, KeyStore};
use afirma_core::{Certificate, DigestAlgorithm, Error, KeyAlgorithm, Result, SignerKey};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use std::ffi::CString;
use std::path::Path;
use std::sync::{Arc, Mutex};

fn err(e: impl std::fmt::Display) -> Error {
    Error::Keystore(e.to_string())
}

struct Module {
    ctx: Pkcs11,
    /// NSS init string referenced by C_Initialize's pReserved; must outlive the module.
    _reserved: Option<CString>,
}

impl Drop for Module {
    fn drop(&mut self) {
        // Pkcs11 finalizes on drop.
    }
}

pub struct Pkcs11Store {
    entries: Vec<KeyEntry>,
}

/// DigestInfo prefixes for CKM_RSA_PKCS (RFC 8017, section 9.2).
fn digest_info_prefix(d: DigestAlgorithm) -> &'static [u8] {
    match d {
        DigestAlgorithm::Sha1 => &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ],
        DigestAlgorithm::Sha256 => &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ],
        DigestAlgorithm::Sha384 => &[
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x02, 0x05, 0x00, 0x04, 0x30,
        ],
        DigestAlgorithm::Sha512 => &[
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x03, 0x05, 0x00, 0x04, 0x40,
        ],
    }
}

/// Converts a raw `r || s` ECDSA signature to DER.
fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    fn int(b: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }
    let half = raw.len() / 2;
    let body = [int(&raw[..half]), int(&raw[half..])].concat();
    let mut out = vec![0x30];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        out.extend([0x81, body.len() as u8]);
    }
    out.extend(body);
    out
}

struct TokenKey {
    module: Arc<Module>,
    slot: Slot,
    key_id: Vec<u8>,
    pin: Option<String>,
    chain: Vec<Certificate>,
    session: Mutex<Option<Session>>,
}

impl TokenKey {
    fn with_session<T>(&self, f: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
        let mut guard = self.session.lock().unwrap();
        if guard.is_none() {
            let s = self.module.ctx.open_ro_session(self.slot).map_err(err)?;
            if let Some(p) = &self.pin {
                match s.login(UserType::User, Some(&AuthPin::new(p.clone().into()))) {
                    Ok(())
                    | Err(cryptoki::error::Error::Pkcs11(
                        cryptoki::error::RvError::UserAlreadyLoggedIn,
                        _,
                    )) => {}
                    Err(cryptoki::error::Error::Pkcs11(
                        cryptoki::error::RvError::PinIncorrect,
                        _,
                    )) => return Err(Error::KeystoreLocked),
                    Err(e) => return Err(err(e)),
                }
            }
            *guard = Some(s);
        }
        f(guard.as_ref().unwrap())
    }
}

impl SignerKey for TokenKey {
    fn certificate_chain(&self) -> &[Certificate] {
        &self.chain
    }

    fn sign(&self, digest: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
        let key_alg = self.chain[0].key_algorithm()?;
        self.with_session(|s| {
            let keys = s
                .find_objects(&[
                    Attribute::Class(ObjectClass::PRIVATE_KEY),
                    Attribute::Id(self.key_id.clone()),
                ])
                .map_err(err)?;
            let key: ObjectHandle = *keys
                .first()
                .ok_or_else(|| err("clave privada no encontrada en el token"))?;
            let hash = digest.digest(data);
            match key_alg {
                KeyAlgorithm::Rsa => {
                    let mut di = digest_info_prefix(digest).to_vec();
                    di.extend_from_slice(&hash);
                    s.sign(&Mechanism::RsaPkcs, key, &di)
                        .map_err(|e| Error::Signing(e.to_string()))
                }
                KeyAlgorithm::Ec => {
                    let raw = s
                        .sign(&Mechanism::Ecdsa, key, &hash)
                        .map_err(|e| Error::Signing(e.to_string()))?;
                    Ok(ecdsa_raw_to_der(&raw))
                }
            }
        })
    }
}

impl Pkcs11Store {
    /// Loads a PKCS#11 module and lists the keys of every token. `pin` logs in when given
    /// (tokens that need it hide private keys until login).
    pub fn open(module_path: impl AsRef<Path>, pin: Option<&str>) -> Result<Self> {
        let path = module_path.as_ref();
        if !path.exists() {
            return Err(Error::Keystore(format!(
                "La biblioteca '{}' no existe",
                path.display()
            )));
        }
        let ctx = Pkcs11::new(path).map_err(err)?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(err)?;
        Self::from_module(
            Arc::new(Module {
                ctx,
                _reserved: None,
            }),
            pin,
        )
    }

    /// Opens an NSS database (`sql:` format) through NSS softokn.
    pub fn open_nss(
        softokn: impl AsRef<Path>,
        db_dir: impl AsRef<Path>,
        pin: Option<&str>,
    ) -> Result<Self> {
        let init = format!(
            "configdir='sql:{}' certPrefix='' keyPrefix='' secmod='secmod.db' flags=readOnly",
            db_dir.as_ref().display()
        );
        let reserved = CString::new(init).map_err(err)?;
        let ctx = Pkcs11::new(softokn.as_ref()).map_err(err)?;
        let ptr = std::ptr::NonNull::new(reserved.as_ptr() as *mut std::ffi::c_void).unwrap();
        // SAFETY: `reserved` lives inside the Module for as long as the context.
        let args =
            unsafe { CInitializeArgs::new_with_reserved(CInitializeFlags::OS_LOCKING_OK, ptr) };
        ctx.initialize(args).map_err(err)?;
        Self::from_module(
            Arc::new(Module {
                ctx,
                _reserved: Some(reserved),
            }),
            pin.or(Some("")),
        )
    }

    fn from_module(module: Arc<Module>, pin: Option<&str>) -> Result<Self> {
        let mut entries = Vec::new();
        for slot in module.ctx.get_slots_with_token().map_err(err)? {
            let session = module.ctx.open_ro_session(slot).map_err(err)?;
            if let Some(p) = pin {
                match session.login(UserType::User, Some(&AuthPin::new(p.to_string().into()))) {
                    Ok(()) => {}
                    Err(cryptoki::error::Error::Pkcs11(
                        cryptoki::error::RvError::UserAlreadyLoggedIn,
                        _,
                    )) => {}
                    Err(cryptoki::error::Error::Pkcs11(
                        cryptoki::error::RvError::PinIncorrect,
                        _,
                    )) => return Err(Error::KeystoreLocked),
                    Err(_) => {}
                }
            }
            // All certificates of the token, to build chains.
            let mut certs: Vec<(Vec<u8>, String, Certificate)> = Vec::new();
            for h in session
                .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
                .map_err(err)?
            {
                let attrs = session
                    .get_attributes(
                        h,
                        &[
                            AttributeType::Value,
                            AttributeType::Id,
                            AttributeType::Label,
                        ],
                    )
                    .map_err(err)?;
                let (mut value, mut id, mut label) = (None, Vec::new(), String::new());
                for a in attrs {
                    match a {
                        Attribute::Value(v) => value = Some(v),
                        Attribute::Id(i) => id = i,
                        Attribute::Label(l) => label = String::from_utf8_lossy(&l).into_owned(),
                        _ => {}
                    }
                }
                if let Some(v) = value {
                    if let Ok(c) = Certificate::from_der(&v) {
                        certs.push((id, label, c));
                    }
                }
            }
            for h in session
                .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
                .map_err(err)?
            {
                let attrs = session
                    .get_attributes(h, &[AttributeType::Id])
                    .map_err(err)?;
                let Some(Attribute::Id(id)) = attrs.into_iter().next() else {
                    continue;
                };
                let Some((_, label, leaf)) = certs.iter().find(|(cid, _, _)| *cid == id).cloned()
                else {
                    continue;
                };
                let mut chain = vec![leaf];
                while let Some(next) = certs.iter().find(|(_, _, c)| {
                    let last = chain.last().unwrap();
                    c.subject() == last.issuer()
                        && last.subject() != last.issuer()
                        && !chain.contains(c)
                }) {
                    chain.push(next.2.clone());
                }
                let alias = if label.is_empty() {
                    chain[0].subject_cn().unwrap_or_default()
                } else {
                    label
                };
                let key = TokenKey {
                    module: module.clone(),
                    slot,
                    key_id: id,
                    pin: pin.map(str::to_string),
                    chain,
                    session: Mutex::new(None),
                };
                entries.push(KeyEntry {
                    alias,
                    key: Arc::new(key),
                });
            }
        }
        Ok(Self { entries })
    }
}

impl KeyStore for Pkcs11Store {
    fn entries(&self) -> Result<Vec<KeyEntry>> {
        Ok(self.entries.clone())
    }
}

/// Known locations of NSS softokn.
pub fn find_softokn() -> Option<std::path::PathBuf> {
    [
        "/usr/lib/x86_64-linux-gnu/libsoftokn3.so",
        "/usr/lib64/libsoftokn3.so",
        "/usr/lib/libsoftokn3.so",
        "/usr/lib/aarch64-linux-gnu/libsoftokn3.so",
        "/usr/lib/x86_64-linux-gnu/nss/libsoftokn3.so",
    ]
    .iter()
    .map(std::path::PathBuf::from)
    .find(|p| p.exists())
}

/// Shared NSS databases in the order of the original (`SharedNssUtil`).
pub fn shared_nss_dirs() -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = std::path::PathBuf::from(home);
        v.push(home.join(".pki/nssdb"));
        v.push(home.join("snap/chromium/current/.pki/nssdb"));
    }
    v.push("/etc/pki/nssdb".into());
    v.into_iter()
        .filter(|d| {
            std::fs::read_dir(d).is_ok_and(|mut r| {
                r.any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("key")))
            })
        })
        .collect()
}
