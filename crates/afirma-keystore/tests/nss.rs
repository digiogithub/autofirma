//! Uses a temporary NSS database (never the user's ~/.pki/nssdb).
use afirma_core::DigestAlgorithm;
use afirma_keystore::{pkcs11, KeyStore};
use std::process::Command;

#[test]
fn nss_database_signs() {
    let Some(softokn) = pkcs11::find_softokn() else {
        return;
    };
    if Command::new("certutil").arg("-H").output().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = format!("sql:{}", dir.path().display());
    assert!(Command::new("certutil")
        .args(["-N", "-d", &db, "--empty-password"])
        .status()
        .unwrap()
        .success());
    let p12 = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../afirma-signers/tests/data/user.p12"
    );
    assert!(Command::new("pk12util")
        .args(["-i", p12, "-d", &db, "-W", "1234", "-K", ""])
        .output()
        .unwrap()
        .status
        .success());
    let store = pkcs11::Pkcs11Store::open_nss(&softokn, dir.path(), None).unwrap();
    let entries = store.entries().unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let key = &entries[0].key;
    assert_eq!(key.certificate_chain().len(), 2);
    let sig = key.sign(DigestAlgorithm::Sha256, b"hola").unwrap();
    assert_eq!(sig.len(), 256);
    // Same result as the software key from the PKCS#12 (deterministic PKCS#1 v1.5).
    let p = afirma_keystore::pkcs12::Pkcs12Store::open(p12, "1234").unwrap();
    let soft = p.entries().unwrap().remove(0).key;
    assert_eq!(soft.sign(DigestAlgorithm::Sha256, b"hola").unwrap(), sig);
}
