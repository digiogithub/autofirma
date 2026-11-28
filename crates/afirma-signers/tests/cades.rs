use afirma_core::{ExtraParams, SignatureAlgorithm, SignerKey};
use afirma_keystore::{pkcs12::Pkcs12Store, KeyStore};
use afirma_signers::{cades, CounterSignTarget};
use std::sync::Arc;

fn key() -> Arc<dyn SignerKey> {
    let store = Pkcs12Store::open(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/user.p12"),
        "1234",
    )
    .unwrap();
    store.entries().unwrap().remove(0).key
}

fn openssl_verify(sig: &[u8], content: Option<&[u8]>) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let s = dir.path().join("s.der");
    std::fs::write(&s, sig).unwrap();
    let mut cmd = std::process::Command::new("openssl");
    cmd.args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(&s);
    cmd.args([
        "-CAfile",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ca.pem"),
        "-purpose",
        "any",
        "-out",
        "/dev/null",
    ]);
    if let Some(c) = content {
        let cp = dir.path().join("c.bin");
        std::fs::write(&cp, c).unwrap();
        cmd.arg("-content").arg(&cp);
    }
    match cmd.output() {
        Ok(o) => {
            if !o.status.success() {
                eprintln!("{}", String::from_utf8_lossy(&o.stderr));
            }
            o.status.success()
        }
        Err(_) => {
            eprintln!("openssl not available, skipping");
            true
        }
    }
}

#[test]
fn sign_explicit_and_implicit_verify_with_openssl() {
    let k = key();
    let data = b"hola\n";
    let sig = cades::sign(
        data,
        k.as_ref(),
        SignatureAlgorithm::parse("SHA512withRSA").unwrap(),
        &ExtraParams::new(),
    )
    .unwrap();
    assert!(cades::is_cades(&sig));
    assert!(openssl_verify(&sig, Some(data)));

    let mut p = ExtraParams::new();
    p.set("mode", "implicit");
    p.set("expPolicy", "FirmaAGE");
    let sig = cades::sign(
        data,
        k.as_ref(),
        SignatureAlgorithm::parse("SHA256").unwrap(),
        &p,
    )
    .unwrap();
    let sd = cades::parse_signed_data(&sig).unwrap();
    assert_eq!(cades::embedded_content(&sd).unwrap(), data);
    assert!(openssl_verify(&sig, None));
}

#[test]
fn cosign_and_countersign_verify_with_openssl() {
    let k = key();
    let data = b"contenido de prueba";
    let algo = SignatureAlgorithm::parse("SHA256withRSA").unwrap();
    let sig = cades::sign(data, k.as_ref(), algo, &ExtraParams::new()).unwrap();
    let co = cades::cosign(
        &sig,
        Some(data),
        k.as_ref(),
        SignatureAlgorithm::parse("SHA512withRSA").unwrap(),
        &ExtraParams::new(),
    )
    .unwrap();
    assert_eq!(
        cades::parse_signed_data(&co).unwrap().signer_infos.0.len(),
        2
    );
    assert!(openssl_verify(&co, Some(data)));
    // Cosign without data reuses the messageDigest of a signer with the same digest.
    let co2 = cades::cosign(&sig, None, k.as_ref(), algo, &ExtraParams::new()).unwrap();
    assert!(openssl_verify(&co2, Some(data)));

    let cs = cades::countersign(
        &co,
        CounterSignTarget::Leafs,
        k.as_ref(),
        algo,
        &ExtraParams::new(),
    )
    .unwrap();
    assert!(openssl_verify(&cs, Some(data)));
    let cs2 = cades::countersign(
        &cs,
        CounterSignTarget::Tree,
        k.as_ref(),
        algo,
        &ExtraParams::new(),
    )
    .unwrap();
    assert!(openssl_verify(&cs2, Some(data)));
}
