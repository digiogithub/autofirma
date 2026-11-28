# autofirma-tauri

A Rust reimplementation of the Spanish government signing client
[AutoFirma](https://github.com/ctt-gob-es/clienteafirma), aiming at full compatibility with the
original: web pages using the official `autoscript.js` keep working, signatures are real
CAdES / PAdES / XAdES / FacturaE, and the batch / triphase signing server speaks the same HTTP
protocol.

Three products share one Rust core:

| Product | Binary | Use |
|---|---|---|
| Desktop app (Tauri) | `autofirma-desktop` | `afirma://` handler for browsers, local signing UI |
| CLI | `autofirma` | Headless signing (servers, Docker); original AutoFirma CLI syntax |
| Server | `autofirma-server` | Triphase `SignatureService`, batch `/presign` + `/postsign`, storage / retrieve servlets |

Status: first complete version (Linux). CAdES, PAdES, XAdES and FacturaE signatures are
cross-validated against the official AutoFirma 1.9 (it verifies ours, and both multisign each
other's signatures); the official Java triphase and batch clients work against
`autofirma-server`. See `docs/compatibility.md` for the feature matrix and the implementation
status, and `docs/architecture.md` for the design.

## Requirements

- Rust (stable or nightly) with Cargo.
- Desktop build only: Tauri 2 system dependencies (WebKitGTK on Linux).
- Optional, for interoperability tests: Java 11+ and the official AutoFirma jar.

## Build

```sh
cargo build --workspace                 # core, CLI, server
cargo build -p autofirma-desktop        # desktop app (needs Tauri deps)
cargo test --workspace                  # tests
```

## Usage

CLI (same syntax as the original `autofirma.jar`):

```sh
autofirma sign -i doc.pdf -o doc_signed.pdf -format pades \
  -store pkcs12:cert.p12 -password 1234 -alias myalias
autofirma sign -i doc.xml -o doc.xsig -format xades -store auto -filter 'subject.contains:GARCIA' \
  -config 'format=XAdES Enveloped\nexpPolicy=FirmaAGE'
autofirma listaliases -store pkcs12:cert.p12 -password 1234
autofirma verify -i doc.xsig
autofirma sign -i ./docs -o ./signed -r -store pkcs12:cert.p12 -password 1234 -alias myalias
autofirma batchsign -i batch.json -preurl https://srv/presign -posturl https://srv/postsign \
  -store pkcs12:cert.p12 -password 1234 -alias myalias
autofirma protocol 'afirma://sign?op=sign&format=CAdES&algorithm=SHA256withRSA&dat=...' \
  -store pkcs12:cert.p12 -password 1234
```

Stores: `auto` (Linux: shared NSS database `~/.pki/nssdb`), `mozilla` (Firefox profile),
`dni` (DNIe through OpenSC), `pkcs11:<module.so>`, `pkcs12:<file>`.

Desktop:

```sh
autofirma-desktop --install     # once per user: local TLS CA, trust in NSS/Firefox, afirma:// handler
autofirma-desktop               # local signing window
# Browsers launch it as: autofirma-desktop "afirma://websocket?ports=...&v=4&idsession=..."
```

Server:

```sh
autofirma-server --listen 0.0.0.0:8080 --config-dir ./docker/config
```

Endpoints (also under the original WAR contexts `/afirma-server-triphase-signer`,
`/afirma-signature-storage`, `/afirma-signature-retriever`): `/SignatureService`,
`/presign`, `/postsign`, `/version`, `/StorageService`, `/RetrieveService`.
Configuration: `tps_config.properties` and `intermediate_config.properties` with the keys of
the original (see `docker/config/`); any key can be overridden with `AFIRMA_<KEY>`.

Docker:

```sh
docker build -f docker/Dockerfile --target server -t autofirma-server .
docker run -p 8080:8080 -v afirma-data:/data autofirma-server
docker build -f docker/Dockerfile --target cli -t autofirma-cli .
docker run --rm -v "$PWD:/work" autofirma-cli sign -i doc.pdf -o doc_signed.pdf \
  -format pades -store pkcs12:cert.p12 -password 1234 -alias myalias
docker compose -f docker/compose.yaml up -d
```

Details for each product are in `docs/`.

## Website

`www-doc/` holds the static project website (Spanish), served by GitHub Pages at
<https://digiogithub.github.io/autofirma/> through `.github/workflows/pages.yml`. Preview it by
opening `www-doc/index.html` or with `python3 -m http.server -d www-doc`.

## License

[EUPL-1.2](LICENSE). The original AutoFirma is dual licensed GPL-2.0+ / EUPL-1.1; strings and
tables copied from it for wire compatibility (error catalogues, MIME table) keep their origin
noted in the source.
