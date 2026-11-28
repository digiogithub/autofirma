use std::process::Command;

const P12: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../afirma-signers/tests/data/user.p12"
);

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_autofirma"))
}

fn ok(c: &mut Command) -> String {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success(), "{s}");
    s
}

#[test]
fn default_store_is_shared_nss() {
    if Command::new("certutil").arg("-H").output().is_err() || afirma_keystore_present().is_none() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let db = home.path().join(".pki/nssdb");
    std::fs::create_dir_all(&db).unwrap();
    let dbarg = format!("sql:{}", db.display());
    assert!(Command::new("certutil")
        .args(["-N", "-d", &dbarg, "--empty-password"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("pk12util")
        .args(["-i", P12, "-d", &dbarg, "-W", "1234", "-K", ""])
        .output()
        .unwrap()
        .status
        .success());
    let out = ok(cli().args(["listaliases"]).env("HOME", home.path()));
    assert!(out.contains("testuser"), "{out}");
    let doc = home.path().join("doc.txt");
    std::fs::write(&doc, b"nss").unwrap();
    let sig = home.path().join("doc.csig");
    ok(cli()
        .arg("sign")
        .arg("-i")
        .arg(&doc)
        .arg("-o")
        .arg(&sig)
        .args(["-filter", "nonexpired:"])
        .env("HOME", home.path()));
    ok(cli().arg("verify").arg("-i").arg(&sig));
}

fn afirma_keystore_present() -> Option<()> {
    [
        "/usr/lib/x86_64-linux-gnu/libsoftokn3.so",
        "/usr/lib64/libsoftokn3.so",
        "/usr/lib/libsoftokn3.so",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).exists())
    .then_some(())
}

#[test]
fn directory_and_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in");
    std::fs::create_dir_all(input.join("sub")).unwrap();
    std::fs::write(input.join("a.txt"), b"a").unwrap();
    std::fs::write(input.join("sub/b.xml"), b"<b/>").unwrap();
    let out = dir.path().join("out");
    let store = format!("pkcs12:{P12}");
    ok(cli()
        .arg("sign")
        .arg("-i")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .args([
            "-r",
            "-store",
            &store,
            "-password",
            "1234",
            "-alias",
            "testuser",
        ]));
    assert!(out.join("a.txt.signed.csig").exists());
    assert!(out.join("sub/b.xml.signed.xsig").exists());
    assert!(out.join("result.log").exists());

    let url = format!(
        "afirma://sign?op=sign&format=XAdES&algorithm=SHA256withRSA&properties={}&dat={}",
        afirma_core::b64::encode_url(b"format=XAdES Detached"),
        afirma_core::b64::encode_url(b"<doc>web</doc>")
    );
    let r = ok(cli().args(["protocol", &url, "-store", &store, "-password", "1234"]));
    let sig = afirma_core::b64::decode(r.trim().split('|').nth(1).unwrap()).unwrap();
    assert!(afirma_signers::verify::verify(&sig, None)
        .unwrap()
        .is_valid());
}
