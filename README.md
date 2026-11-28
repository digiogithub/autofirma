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

Status: under active development. See `docs/compatibility.md` for the feature matrix
(what is required vs planned) and `docs/architecture.md` for the design.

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
autofirma sign -i doc.pdf -o doc.signed.pdf -format pades \
  -store pkcs12:cert.p12 -password 1234 -alias myalias
autofirma listaliases -store pkcs12:cert.p12 -password 1234
```

Desktop:

```sh
autofirma-desktop --install     # once per user: local TLS CA, trust in NSS/Firefox, afirma:// handler
autofirma-desktop               # local signing window
# Browsers launch it as: autofirma-desktop "afirma://websocket?ports=...&v=4&idsession=..."
```

Server:

```sh
autofirma-server --listen 0.0.0.0:8080 --config-dir ./config
# or
docker build -f docker/Dockerfile.server -t autofirma-server .
docker run -p 8080:8080 autofirma-server
```

Details for each product are in `docs/`.

## License

[EUPL-1.2](LICENSE). The original AutoFirma is dual licensed GPL-2.0+ / EUPL-1.1; strings and
tables copied from it for wire compatibility (error catalogues, MIME table) keep their origin
noted in the source.
