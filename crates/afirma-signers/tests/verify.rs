use afirma_signers::verify::verify;

fn golden(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/data/golden/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn java_signatures_verify() {
    let dir = format!("{}/tests/data/golden", env!("CARGO_MANIFEST_DIR"));
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let data = std::fs::read(e.path()).unwrap();
        let r = verify(&data, None).unwrap_or_else(|err| panic!("{}: {err}", e.path().display()));
        assert!(r.is_valid(), "{}: {:?}", e.path().display(), r.signers);
    }
}

#[test]
fn tampering_is_detected() {
    // CAdES implicit: change the embedded content.
    let mut c = golden("cades-sha256-implicit-age.csig");
    let i = c.windows(4).position(|w| w == b"hola").unwrap();
    c[i] = b'X';
    assert!(!verify(&c, None).unwrap().is_valid());
    // XAdES: change signed data and signed properties.
    let x = String::from_utf8(golden("xades-detached-xml.xsig")).unwrap();
    assert!(!verify(x.replace(">hola<", ">HOLA<").as_bytes(), None)
        .unwrap()
        .is_valid());
    assert!(
        !verify(x.replace("SigningTime>2", "SigningTime>1").as_bytes(), None)
            .unwrap()
            .is_valid()
    );
    let e = String::from_utf8(golden("xades-enveloped.xsig")).unwrap();
    assert!(
        !verify(e.replace("<a>hola</a>", "<a>adios</a>").as_bytes(), None)
            .unwrap()
            .is_valid()
    );
}
