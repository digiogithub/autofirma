# Architecture

Goal: one Rust core shared by three products, all compatible with the original AutoFirma
(see `docs/compatibility.md`):

1. **Desktop app** (Tauri): `afirma://` handler, local wss server, certificate dialog, file signing UI.
2. **CLI** (`autofirma`): headless signing on servers and in Docker; original CLI syntax plus extras.
3. **Server** (`autofirma-server`): triphase `SignatureService`, batch `/presign` + `/postsign`,
   `/version`, `StorageService`, `RetrieveService`, deployable in Docker.

## Workspace layout

```
Cargo.toml                    workspace
crates/
  afirma-core/                shared types: errors + codes, extraParams (Java .properties),
                              Base64 variants, algorithms/OIDs, certificate helpers,
                              certificate filters, the `SignerKey` trait
  afirma-keystore/            keystores: PKCS#12, PKCS#11 (cryptoki: NSS softokn, OpenSC/DNIe,
                              SoftHSM), Windows CNG and macOS Keychain (cfg-gated, later)
  afirma-signers/             formats: CAdES/CMS, PAdES, XAdES, FacturaE, ASiC-S, PKCS#1 (NONE);
                              each split into pre-sign / post-sign so triphase reuses it;
                              format detection and `auto` resolution
  afirma-protocol/            web invocation: afirma:// parsing, params per operation, DES/AES
                              ciphers, response encoding, SAF/AF error codes, servlet client
                              (storage/retrieve), wss WebSocket server, operation dispatcher
                              with a `UserInteraction` trait (cert selection, save/load dialogs)
  afirma-batch/               JSON batch model; client flow (presign -> PKCS#1 -> postsign);
                              server engine (serial + concurrent, stoponerror, rollback),
                              TriphaseData (XML + JSON), document managers, cache
  afirma-server/              binary: axum HTTP server exposing original endpoints
  afirma-cli/                 binary: `autofirma` CLI
src-tauri/                    desktop app (Tauri 2), thin layer over afirma-protocol
dist/                         desktop frontend (static HTML/CSS/JS)
docker/                       Dockerfiles (cli, server) + compose example
tests/interop/                cross-validation scripts against the official Java client
docs/                         compatibility, architecture, reference notes
```

Dependency direction: `core` <- `keystore`, `signers` <- `batch` <- `protocol` <- (`cli`, `src-tauri`);
`server` depends on `core`, `signers`, `batch`. No crate depends on Tauri except `src-tauri`.

## Key abstractions

```rust
/// A private key that can produce PKCS#1 v1.5 (RSA) or ECDSA signatures.
/// Raw key material is never required: PKCS#11 and OS stores sign inside the token.
pub trait SignerKey: Send + Sync {
    fn certificate_chain(&self) -> &[Certificate];        // leaf first
    fn key_algorithm(&self) -> KeyAlgorithm;               // Rsa | Ec(curve)
    fn sign(&self, digest: DigestAlgorithm, data: &[u8]) -> Result<Vec<u8>>; // signs data (hashes inside)
}

/// Every format implements the three-phase split. One-shot signing = pre + local sign + post.
pub trait TriphaseFormat {
    fn pre(&self, op: CryptoOp, data: &Input, chain: &[Certificate], algo: SignAlgorithm,
           params: &ExtraParams) -> Result<TriphaseData>;
    fn post(&self, op: CryptoOp, data: &Input, chain: &[Certificate], algo: SignAlgorithm,
            params: &ExtraParams, signed: &TriphaseData) -> Result<Vec<u8>>;
}
```

The PRE payloads (`PRE`, `NEED_PRE`, `NEED_DATA`, `TIME`, `PID`, `BASE`, ...) are exactly those of
the Java server, so our client works with the Java server and the Java client works with our
server.

## Technology choices

| Concern | Choice | Why |
|---|---|---|
| ASN.1 / X.509 / CMS | RustCrypto `der`, `x509-cert`, `cms`, `const-oid` | Pure Rust, full control of signed attributes, cross-compiles |
| RSA / ECDSA / hashes | RustCrypto `rsa`, `p256`/`p384`, `sha1`, `sha2` | Pure Rust; signing hidden behind `SignerKey` |
| PKCS#12 | `p12-keystore` (pure Rust) | Legacy RC2/3DES support checked in tests; fallback documented |
| PKCS#11 | `cryptoki` | NSS softokn, OpenSC (DNIe), SoftHSM for tests |
| DES / AES / HMAC | `des`, `aes`, `cbc`, `hmac` | Servlet ciphers and triphase HMAC |
| PDF | `lopdf` for parsing + own incremental-update writer | Byte-exact ByteRange control |
| XML | Own parser (keeps prefixes, spans, encoding) + own Canonical XML 1.0 inclusive/exclusive, cross-checked with `xmllint --c14n` | Enveloped signatures are inserted without rewriting the original text |
| HTTP server | `axum` + `tokio` | Server endpoints |
| HTTP client | `ureq` (rustls, blocking) | Triphase/batch/servlet client; operations run on worker threads |
| WebSocket | `tungstenite` + `rustls` (thread per connection) | wss on 127.0.0.1; local CA generated with `rcgen` |
| ZIP | `zip` (planned) | ASiC-S |
| CLI | `clap` with a custom front end for the original `-option` syntax | Original syntax uses single-dash long options |

The previous prototype used OpenSSL (vendored). The core drops it: pure Rust builds are
simpler for Windows/macOS and for static Docker images.

## Desktop app

- Single binary `autofirma-desktop` (Tauri). Invoked by the OS with `afirma://...` as argv[1]
  (exactly like the Java client), or launched normally for the file signing UI.
- `afirma://websocket` starts the wss server on the requested ports (127.0.0.1 only) with the
  locally generated certificate; operations run through `afirma-protocol::Dispatcher`.
- `UserInteraction` is implemented by Tauri windows: certificate selection, PIN/password,
  confirmation, save/load file dialogs. The CLI implements it non-interactively.
- First run / installer step (`autofirma-desktop --install`): generate CA + `127.0.0.1`
  certificate in the app data dir, import CA into NSS DBs / system store, register the
  `afirma` scheme (desktop file, Firefox prefs).

## CLI

- `autofirma sign|cosign|countersign|listaliases|verify|batchsign` with the original options.
- Extras: directory input (`-i dir -o outdir [-r]`), JSON batches in `batchsign`, and
  `autofirma protocol <afirma://...>` (headless web invocation, handy for scripts and tests).
  The server is its own binary.
- Keystores: `-store pkcs12:<file>`, `-store pkcs11:<lib>`, `-store auto` (NSS on Linux).

## Server

- One axum app with routes:
  `/afirma-server-triphase-signer/SignatureService`, `/afirma-server-triphase-signer/presign`,
  `/afirma-server-triphase-signer/postsign`, `/afirma-server-triphase-signer/version`,
  `/afirma-signature-storage/StorageService`, `/afirma-signature-retriever/RetrieveService`,
  and the same routes without the context prefix (for reverse proxies).
- Config: reads `tps_config.properties` and `intermediate_config.properties` from
  `AFIRMA_CONFIG_PATH` (or `--config-dir`), same keys as the original; environment overrides
  `AFIRMA_<KEY>`.
- Document managers: `selfish` (default), `filesystem`; trait for custom ones.
- Stateless except filesystem cache / temp store directories (volume in Docker).

## Docker

- `docker/Dockerfile`, targets `server` and `cli`: `rust:1-bookworm` builder ->
  `debian:bookworm-slim`, non-root user, `/data` volume, default configuration in `/config`
  (`AFIRMA_CONFIG_PATH`), `EXPOSE 8080`. The CLI image adds NSS and OpenSC for mounted
  NSS databases and smart cards.
- `docker/compose.yaml`: server service with a data volume.

## Testing strategy

- Unit tests per crate (parsers, encoders, error strings).
- Golden structure tests: compare ASN.1/XML structure of our signatures against signatures
  produced by the official 1.9 jar (`AFIRMA_JAR`, default
  `/www/autofirma/reference-bin/deb/usr/lib/Autofirma/autofirma.jar`).
- Interop (`tests/interop/`, skipped when Java or the jar are missing):
  - sign with Rust, verify with Java (`autofirma.jar verify`) and with `openssl cms -verify`, `pdfsig`;
  - sign with Java, cosign/countersign with Rust and the reverse;
  - Java triphase/batch client classes against our server, our client against requests
    recorded from the Java server logic.
- Test certificates are generated (never real personal certificates).
