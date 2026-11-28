use afirma_batch::client;
use afirma_batch::CryptoOp;
use afirma_core::{b64, ExtraParams, Properties, SignatureAlgorithm, SignerKey};
use afirma_keystore::{pkcs12::Pkcs12Store, KeyStore};
use afirma_signers::verify::{verify, Validity};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Not `127.0.0.1`: the original client refuses exactly `localhost` and `127.0.0.1`.
const HOST: &str = "127.0.0.2";
const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../afirma-signers/tests/data");

struct Server {
    child: Child,
    base: String,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn start(extra_config: &str) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind((HOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    std::fs::create_dir_all(dir.path().join("in")).unwrap();
    std::fs::create_dir_all(dir.path().join("out")).unwrap();
    std::fs::create_dir_all(dir.path().join("tmp")).unwrap();
    std::fs::write(
        dir.path().join("tps_config.properties"),
        format!(
            "docmanager.filesystem.indir={0}/in\ndocmanager.filesystem.outdir={0}/out\ndocmanager.filesystem.overwrite=true\n{extra_config}",
            dir.path().display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("intermediate_config.properties"),
        format!("tmpDir={}/tmp\n", dir.path().display()),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_autofirma-server"))
        .args(["--listen", &format!("{HOST}:{port}"), "--config-dir"])
        .arg(dir.path())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while std::net::TcpStream::connect((HOST, port)).is_err() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    }
    Server {
        child,
        base: format!("http://{HOST}:{port}/afirma-server-triphase-signer"),
        _dir: dir,
    }
}

fn key() -> Arc<dyn SignerKey> {
    Pkcs12Store::open(format!("{DATA}/user.p12"), "1234")
        .unwrap()
        .entries()
        .unwrap()
        .remove(0)
        .key
}

fn assert_valid(sig: &[u8], data: Option<&[u8]>) {
    let r = verify(sig, data).unwrap();
    assert!(
        r.signers.iter().all(|s| s.validity == Validity::Valid),
        "{:?}",
        r.signers
    );
}

#[test]
fn triphase_all_formats() {
    let s = start("");
    let url = format!("{}/SignatureService", s.base);
    let k = key();
    let algo = SignatureAlgorithm::parse("SHA256withRSA").unwrap();
    let none = ExtraParams::new();
    let data = b"datos trifasicos";

    let cades = client::triphase_sign(
        &url,
        "CAdES",
        CryptoOp::Sign,
        data,
        k.as_ref(),
        algo,
        &Properties::parse("mode=implicit"),
    )
    .unwrap();
    assert_valid(&cades, None);
    let co = client::triphase_sign(
        &url,
        "CAdES",
        CryptoOp::Cosign,
        &cades,
        k.as_ref(),
        algo,
        &none,
    )
    .unwrap();
    assert_eq!(verify(&co, None).unwrap().signers.len(), 2);
    assert_valid(&co, None);
    let cs = client::triphase_sign(
        &url,
        "CAdES",
        CryptoOp::Countersign,
        &co,
        k.as_ref(),
        algo,
        &Properties::parse("target=tree"),
    )
    .unwrap();
    assert_eq!(verify(&cs, None).unwrap().signers.len(), 4);
    assert_valid(&cs, None);

    let pdf = std::fs::read(format!("{DATA}/pdf/multipage.pdf")).unwrap();
    let pades = client::triphase_sign(
        &url,
        "PAdEStri",
        CryptoOp::Sign,
        &pdf,
        k.as_ref(),
        algo,
        &none,
    )
    .unwrap();
    assert_valid(&pades, None);

    let xml = b"<?xml version=\"1.0\"?><doc Id=\"d\"><a>x</a></doc>";
    for f in ["XAdES Enveloping", "XAdES Detached", "XAdES Enveloped"] {
        let p = Properties::parse(&format!("format={f}"));
        let x = client::triphase_sign(&url, "XAdES", CryptoOp::Sign, xml, k.as_ref(), algo, &p)
            .unwrap();
        assert_valid(&x, None);
        let xc = client::triphase_sign(
            &url,
            "XAdES",
            CryptoOp::Countersign,
            &x,
            k.as_ref(),
            algo,
            &none,
        )
        .unwrap();
        assert_valid(&xc, None);
    }
    let fe = std::fs::read(format!("{DATA}/facturae/factura_sinFirmar.xml")).unwrap();
    let fes = client::triphase_sign(
        &url,
        "FacturaE",
        CryptoOp::Sign,
        &fe,
        k.as_ref(),
        algo,
        &none,
    )
    .unwrap();
    assert_valid(&fes, None);
}

#[test]
fn triphase_with_hmac_and_errors() {
    let s = start("verification.key=secreto\n");
    let url = format!("{}/SignatureService", s.base);
    let k = key();
    let algo = SignatureAlgorithm::parse("SHA512withRSA").unwrap();
    let sig = client::triphase_sign(
        &url,
        "CAdES",
        CryptoOp::Sign,
        b"x",
        k.as_ref(),
        algo,
        &ExtraParams::new(),
    )
    .unwrap();
    assert_valid(&sig, Some(b"x"));
    let post = |body: &str| -> String {
        let mut r = ureq::post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(body)
            .unwrap();
        r.body_mut().read_to_string().unwrap()
    };
    assert_eq!(
        post(""),
        "ERR-1: No se ha indicado la operacion a realizar\n"
    );
    assert_eq!(
        post("op=pre"),
        "ERR-13: No se indicado una sub-operacion valida a realizar (firma, cofirma,...)\n"
    );
    assert_eq!(
        post("op=pre&cop=sign"),
        "ERR-4: No se ha indicado el formato de firma\n"
    );
    assert_eq!(
        post("op=pre&cop=sign&format=CAdES"),
        "ERR-5: No se ha indicado el certificado de usuario\n"
    );
    assert_eq!(post("op=x"), "ERR-11: Operacion desconocida\n");
    let mut r = ureq::get(&format!("{}/version", s.base)).call().unwrap();
    assert!(r
        .body_mut()
        .read_to_string()
        .unwrap()
        .starts_with("autofirma-server"));
}

#[test]
fn json_batch_serial_and_concurrent() {
    const FS: &str =
        "document.manager=es.gob.afirma.triphase.server.document.FileSystemDocumentManager\n";
    for cfg in [
        FS.to_string(),
        format!("{FS}concurrent.enable=true\nconcurrent.maxsigns=2\n"),
    ] {
        let s = start(&cfg);
        let indir = s._dir.path().join("in");
        std::fs::write(indir.join("a.txt"), b"documento A").unwrap();
        std::fs::write(indir.join("b.xml"), b"<doc><b>B</b></doc>").unwrap();
        std::fs::copy(format!("{DATA}/pdf/multipage.pdf"), indir.join("c.pdf")).unwrap();
        let r = |n: &str| b64::encode(n.as_bytes());
        let batch = serde_json::json!({
            "stoponerror": false,
            "format": "CAdES",
            "algorithm": "SHA256",
            "singlesigns": [
                {"id": "1", "datareference": r("a.txt")},
                {"id": "2", "datareference": r("b.xml"), "format": "XAdES", "extraparams": b64::encode(b"format=XAdES Enveloped")},
                {"id": "3", "datareference": r("c.pdf"), "format": "PAdES"},
                {"id": "4", "datareference": r("missing.txt")}
            ]
        });
        let out = client::sign_batch(
            batch.to_string().as_bytes(),
            &format!("{}/presign", s.base),
            &format!("{}/postsign", s.base),
            key().as_ref(),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let res: Vec<(String, String)> = v["signs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["id"].as_str().unwrap().to_string(),
                    x["result"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        for id in ["1", "2", "3"] {
            assert!(
                res.contains(&(id.to_string(), "DONE_AND_SAVED".to_string())),
                "{out}"
            );
        }
        assert!(
            res.iter().any(|(i, r)| i == "4" && r == "ERROR_PRE"),
            "{out}"
        );
        let outdir = s._dir.path().join("out");
        assert_valid(
            &std::fs::read(outdir.join("a.csig")).unwrap(),
            Some(b"documento A"),
        );
        assert_valid(&std::fs::read(outdir.join("b.xsig")).unwrap(), None);
        assert_valid(&std::fs::read(outdir.join("c.pdf")).unwrap(), None);
    }
}

#[test]
fn storage_and_retrieve() {
    let s = start("");
    let base = s.base.replace("/afirma-server-triphase-signer", "");
    let post = |path: &str, body: &str| -> String {
        let mut r = ureq::post(&format!("{base}{path}"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(body)
            .unwrap();
        r.body_mut().read_to_string().unwrap()
    };
    assert_eq!(
        post(
            "/afirma-signature-storage/StorageService",
            "op=put&v=1_0&id=abc123&dat=hola%20mundo"
        ),
        "OK"
    );
    assert_eq!(
        post(
            "/afirma-signature-retriever/RetrieveService",
            "op=get&v=1_0&id=abc123"
        ),
        "hola mundo\n"
    );
    assert_eq!(
        post(
            "/afirma-signature-retriever/RetrieveService",
            "op=get&v=1_0&id=abc123"
        ),
        "ERR-06:=El identificador para los datos es inválido\n"
    );
    assert_eq!(
        post(
            "/afirma-signature-storage/StorageService",
            "op=put&v=1_0&id=../x&dat=1"
        ),
        "ERR-06:=El identificador para los datos es inválido\n"
    );
    assert_eq!(
        post("/afirma-signature-storage/StorageService", "op=put&id=a"),
        "ERR-20:=No se ha indicado la versión de la sintaxis de la operación\n"
    );
}

mod protocol {
    use super::*;
    use afirma_keystore::KeyEntry;
    use afirma_protocol::dispatcher::{
        Channel, Dispatcher, FileRequest, Interaction, KeyStoreProvider,
    };
    use afirma_protocol::{cipher::ServerCipher, errors, ProtocolError, ProtocolVersion};

    struct Ui;
    impl Interaction for Ui {
        fn select_certificate(&self, e: &[KeyEntry], _: bool) -> Result<KeyEntry, ProtocolError> {
            Ok(e[0].clone())
        }
        fn load_files(&self, _: &FileRequest) -> Result<Vec<(String, Vec<u8>)>, ProtocolError> {
            Err(ProtocolError::new(errors::CANCELLED))
        }
        fn save_file(&self, _: &FileRequest, _: &[u8]) -> Result<(), ProtocolError> {
            Ok(())
        }
    }
    struct Stores;
    impl KeyStoreProvider for Stores {
        fn open(
            &self,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Box<dyn KeyStore>, ProtocolError> {
            Ok(Box::new(
                Pkcs12Store::open(format!("{DATA}/user.p12"), "1234").unwrap(),
            ))
        }
    }

    fn dispatcher() -> Dispatcher {
        Dispatcher::new(Arc::new(Ui), Arc::new(Stores))
    }

    fn props(p: &str) -> String {
        b64::encode_url(p.as_bytes())
    }

    #[test]
    fn batch_and_triphase_through_protocol() {
        let s = start(
            "document.manager=es.gob.afirma.triphase.server.document.FileSystemDocumentManager\n",
        );
        std::fs::write(s._dir.path().join("in/x.txt"), b"lote").unwrap();
        let batch = serde_json::json!({"format":"CAdES","algorithm":"SHA512","singlesigns":[{"id":"x","datareference": b64::encode(b"x.txt")}]});
        let url = format!(
            "afirma://batch?op=batch&batchpresignerurl={}/presign&batchpostsignerurl={}/postsign&jsonbatch=true&needcert=true&properties={}&dat={}",
            s.base,
            s.base,
            props("headless=true"),
            b64::encode_url(batch.to_string().as_bytes())
        );
        let v41 = ProtocolVersion::parse("4").with_jvc(4);
        let out = dispatcher().handle(&url, Channel::Local, v41);
        let (res, cert) = out.split_once('|').expect(&out);
        let res = String::from_utf8(b64::decode(res).unwrap()).unwrap();
        assert!(res.contains("DONE_AND_SAVED"), "{res}");
        afirma_core::Certificate::from_der(&b64::decode(cert).unwrap()).unwrap();
        // Local batch services are refused like in the original.
        let local = url.replace(HOST, "127.0.0.1");
        assert!(dispatcher()
            .handle(&local, Channel::Local, v41)
            .starts_with("err-00:=AF"));

        // CAdEStri with the default (selfish) manager of a second server.
        let s2 = start("");
        let url =
            format!(
            "afirma://sign?op=sign&format=CAdEStri&algorithm=SHA256withRSA&properties={}&dat={}",
            props(&format!("serverUrl={}/SignatureService\nheadless=true\nmode=implicit", s2.base)),
            b64::encode_url(b"datos tri")
        );
        let out = dispatcher().handle(&url, Channel::Local, v41);
        let sig = b64::decode(out.split('|').nth(1).expect(&out)).unwrap();
        assert_valid(&sig, None);
    }

    #[test]
    fn servlet_mode_with_cipher_and_fileid() {
        let s = start("");
        let base = s.base.replace("/afirma-server-triphase-signer", "");
        let st = format!("{base}/afirma-signature-storage/StorageService");
        let rt = format!("{base}/afirma-signature-retriever/RetrieveService");
        let key = "12345678";
        let des = ServerCipher::des(key).unwrap();
        // Long-URL mode: the page stores the XML parameters ciphered and passes only fileid.
        let xml = format!(
            "<sign><e k=\"op\" v=\"sign\"/><e k=\"format\" v=\"CAdES\"/><e k=\"algorithm\" v=\"SHA512withRSA\"/><e k=\"properties\" v=\"{}\"/><e k=\"dat\" v=\"{}\"/></sign>",
            props("headless=true"),
            b64::encode_url(b"firma por servidor intermedio")
        );
        let ciphered = des.cipher(b64::encode(xml.as_bytes()).as_bytes()).unwrap();
        let mut r = ureq::post(&st)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(&format!("op=put&v=1_0&id=file01&dat={ciphered}"))
            .unwrap();
        assert_eq!(r.body_mut().read_to_string().unwrap(), "OK");
        let url = format!(
            "afirma://sign?fileid=file01&rtservlet={rt}&stservlet={st}&id=resp01&key={key}&ver=3"
        );
        dispatcher().handle(&url, Channel::Servlet, ProtocolVersion::V0);
        let mut r = ureq::post(&rt)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send("op=get&v=1_0&id=resp01")
            .unwrap();
        let stored = r.body_mut().read_to_string().unwrap();
        let fields: Vec<&str> = stored.trim_end().split('|').collect();
        assert_eq!(fields.len(), 2, "{stored}");
        let sig = des.decipher(fields[1]).unwrap();
        assert_valid(&sig, None);
    }
}
