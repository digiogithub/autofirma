# Compatibility with the original AutoFirma

Target: behave like the official AutoFirma (ctt-gob-es/clienteafirma, analysed at master
`bd9254be70`, 2026-10-19; binary reference: official Linux package 1.9) so that existing web
integrations (AutoScript.js 1.10.1, AEAT, sede electrónica sites, @firma) and existing batch /
triphase server clients work unchanged.

Detailed findings with source references live in `docs/reference/`:

- `reference/protocol.md`: `afirma://` scheme, WebSocket / socket / servlet channels, responses, SAF codes, AutoScript.js.
- `reference/formats.md`: CAdES, PAdES, XAdES, FacturaE, ASiC-S, triphase per format, extraParams.
- `reference/server.md`: SignatureService (triphase), `/presign`, `/postsign`, StorageService, RetrieveService, config.
- `reference/keystores-prefs-cli.md`: keystores, certificate filters, preferences, original CLI, configurator.

Priority legend:

- **must**: required for the first compatible release.
- **later**: planned, not required for the first release.
- **no**: out of scope (obsolete or unused by current integrations).

## 1. Entry points (desktop)

| Item | Priority | Notes |
|---|---|---|
| `afirma://` URL handler registration (Linux desktop file, Windows `HKCR\afirma`, macOS `CFBundleURLSchemes`) | must | Linux first; Windows/macOS via Tauri bundler |
| `afirma://websocket?ports=..&v=4&jvc=..&idsession=..` launch | must | Main path used by AutoScript.js on desktop browsers |
| WebSocket server, **wss** on 127.0.0.1, ports in order, default 63117 | must | Needs local CA + `127.0.0.1` cert trusted by browsers |
| Echo `echo=-idsession=<ID>@EOF` -> `OK`, session id check (`SAF_46`), remote must be 127.0.0.1 | must | |
| Async mode (`jvc > 3`): `#wait` + `getresult?idsession=` polling | must | |
| Sync mode (`jvc <= 3`) | must | Cheap once async exists |
| Timeouts (30 s first message, 60 s / 240 s batch connection-lost, exit on close) | must | Exit behaviour configurable when running as resident app |
| `afirma://sign|cosign|countersign` | must | |
| `afirma://batch` (JSON and XML batch, `localBatchProcess`) | must (JSON), later (XML, local) | |
| `afirma://selectcert` | must | |
| `afirma://signandsave` | must | |
| `afirma://save` | must | |
| `afirma://load` (single, multiload) | must | |
| Servlet mode: `stservlet`, `rtservlet`, `fileid`, `id`, `ver`, `aw` active waiting, XML form of params | must | Used when pages force `setForceWSMode(true)` and by mobile-like flows |
| Ciphers: DES (`key`, `DES/ECB/NoPadding`, `<pad>.<b64url>`), AES (`cipher` JSON, `AES/CBC/PKCS5Padding`, `legacydes` fallback) | must | |
| `afirma://service` legacy TLS socket (`cmd=`, `fragment=`, `firm=`, `send=`) | later | Reported incompatible with AutoScript 1.10.1 (v=4); verify before investing |
| v3 WebSocket server | later | Reported broken in the original; verify |
| `mcv` minimum version, `dlgload`, `servicetimeout`, `appname`, `sticky`/`resetsticky` | must | |
| `dat` resolution: Base64 (URL-safe tolerated), `gzip=true`, http(s) download, reject `file:` | must | `ftp://` later |
| Servlet URL validation (http/https, not localhost, no `?`/`=`) -> `SAF_13` | must | |
| Response formats (`cert|sig|extra`, `CANCEL`, `err-NN:=AFxxxxxx - msg` for >= 4.1, `SAF_xx: msg` otherwise) | must | Exact strings from `protocolmessages_es_ES.properties` |
| AutoScript.js itself | no (reuse original) | We do not ship our own JS; pages keep the official one |
| JNLP / webstart | no | |
| Android `intent://` | no | Desktop only |

## 2. Signature formats

| Format / feature | Priority | Notes |
|---|---|---|
| CAdES sign explicit/implicit, SHA-256/384/512 with RSA | must | Real CMS SignedData, signed attributes as original |
| CAdES signingCertificateV2/V1, contentHint, signingTime, policy (`expPolicy=FirmaAGE`, explicit params) | must | |
| CAdES cosign | must | |
| CAdES countersign (tree, leafs) | must | |
| CAdES roles, signerLocation, commitment types, mimeType attribute | later | |
| CAdES `precalculatedHashAlgorithm` | must | Needed by ASiC and batch |
| CAdES baseline profile | later | |
| PAdES sign (ETSI.CAdES.detached default, adbe.pkcs7.detached option), invisible | must | Incremental update always (deviation, see below) |
| PAdES cosign (= sign on signed PDF) | must | |
| PAdES dictionary params (`signReason`, `signatureProductionCity`, `signerContact`, `signTime`) | must | |
| PAdES visible signature (field, page, position, layer2 text and tags, font) | must | Rubric image later |
| PAdES rubric image, certification level, attachments, images, encrypted PDFs, shadow-attack checks | later | |
| XAdES Enveloping / Detached / Enveloped, SHA-256/512, inclusive C14N | must | Structure and Ids like original |
| XAdES policy (`FirmaAGE`), SignatureProductionPlace, SignerRole, DataObjectFormat | must | |
| XAdES cosign | must | |
| XAdES countersign (tree, leafs) | must | nodes/signers later |
| XAdES Externally Detached, manifest, `nodeToSign`, XPath insertion, baseline profile | later | |
| FacturaE 3.1 / 3.0 | must | |
| CAdES-ASiC-S / XAdES-ASiC-S | later | |
| CMS/PKCS#7 plain, XMLDSig, ODF, OOXML | later | |
| `NONE` (PKCS#1 raw) | must | Needed by batch/triphase |
| `auto` format resolution and signature detection | must | |
| Timestamps (TSA: `tsaURL` etc.) | later | |
| Signature validation (`verify`) | later | Basic structural + crypto check must for tests |

## 3. Triphase and batch

| Item | Priority | Notes |
|---|---|---|
| Triphase client: CAdEStri, PAdEStri, XAdEStri, FacturaEtri (pre/post against `serverUrl`) | must | |
| Triphase server `SignatureService` (op pre/post, all params, TriphaseData XML, HMAC, cache, error codes ERR-1..21 including quirks) | must | |
| `/presign`, `/postsign` JSON batch server (serial and concurrent, `stoponerror`, rollback, result states, limits) | must | |
| `/version` | must | |
| Document managers: Selfish (default), FileSystem (indir/outdir/overwrite/maxDocSize) | must | Pluggable trait for other backends |
| Cache manager (filesystem) | must | |
| JSON batch client (desktop + CLI) | must | |
| Legacy XML batch client | later | No server in the original repo |
| StorageService / RetrieveService servers | must | Needed for servlet mode deployments |
| Config files `tps_config.properties`, `intermediate_config.properties`, `clienteafirma.config.path` | must | Also env var for Docker |

## 4. Keystores

| Item | Priority | Notes |
|---|---|---|
| PKCS#12 / PFX file | must | |
| PKCS#11 module (generic) | must | Covers DNIe via OpenSC, smartcards, HSM, SoftHSM in tests |
| Linux shared NSS DB (`~/.pki/nssdb`) | must | Through NSS softokn PKCS#11 |
| Firefox profile NSS (`MOZ_UNI`) | later | |
| Windows CAPI/CNG store | must (desktop Windows) | Implemented after Linux path is complete |
| macOS Keychain | must (desktop macOS) | Same |
| DNIe native (jmulticard-like) | no | Use PKCS#11 (OpenSC) instead |
| `keystore`/`ksb64` param, sticky selection, `defaultKeystore` prefs | must | |
| Certificate filters (`filter`, `filters`, `filters.N`; all prefixes) | must | `ssl:`/`qualified:` DNIe-specific later |
| Default "hide expired", `headless` + `mandatoryCertSelection` auto-select | must | |

## 5. CLI

| Item | Priority | Notes |
|---|---|---|
| Original CLI syntax: `sign`, `cosign`, `countersign`, `listaliases`, `verify`, `batchsign` with `-i -o -format -algorithm -store -password -alias -filter -config -xml` | must | Exit codes 0/-1, messages like original |
| Extra subcommands (`serve`, `batch` JSON local, directory signing) | must | Our additions, clearly documented |
| Massive/directory signing (`.signed`/`.cosign`/`.countersign` naming) | later | |

## 6. Preferences and configuration

| Item | Priority | Notes |
|---|---|---|
| Signing defaults (hash algorithm, default format per file type, policies, PAdES visible text) | must | Own config file (TOML), keys named after the original |
| Admin-locked preferences | later | |
| Reading original Java Preferences store | no | |
| Proxy settings | later | |
| Secure domains list (`secureDomainsList`, `secureConnections`) | must | Restricts servlet/batch URLs |

## 7. Installer / configurator

| Item | Priority | Notes |
|---|---|---|
| Generate local CA + `127.0.0.1` server cert (RSA 2048, SAN IP 127.0.0.1 + DNS localhost) | must | |
| Install CA into NSS DBs (Chrome, Firefox profiles) and system store | must | Linux: `certutil`; others later |
| Firefox `afirma` handler prefs | must | |
| Plugins | no | |

## Deliberate deviations (documented, reversible)

1. **PAdES always uses incremental update.** The original rewrites an unsigned PDF; incremental
   update is valid PAdES, keeps the original bytes and is simpler and safer.
2. **XAdES Ids:** same patterns as the original where observable; UUIDs differ per signature
   (as in the original).
3. **No Java Preferences store:** configuration lives in our own file; names mirror the original keys.
4. **Server config:** besides `clienteafirma.config.path`-style directory, environment variables
   are accepted (Docker).
5. **Times are written in UTC**: XAdES `SigningTime` uses `Z`, PAdES `/M` uses `+00'00'`
   (the original uses the local offset). Same instant, different textual form.
6. **PAdES** does not add the ESIC developer extension nor the XMP sign history, and does not
   reuse an existing empty signature field (`signatureField` creates a new field); obfuscation
   of identifiers in the visible text (`obfuscateCertText`) is not applied yet.
7. **FileSystemDocumentManager rollback** deletes the produced signature in `outdir`; the
   original deletes the input file in `indir`.
8. **Legacy XML batches** (`afirma://batch` without `jsonbatch`, `batchsign` CLI) are not
   implemented yet: the original server repository does not implement them either.
9. **Quirks** of the original server (ERR-14 shape, missing batch `format` -> 500, serial
   result quirk) are reproduced where a client could depend on them; each is listed in
   `reference/server.md` and covered by a test.

## Implementation status

Updated at each milestone. "Verified" means checked by `tests/interop` against the official
AutoFirma 1.9 jar (Java verifies our output, Java and Rust multisign each other's output) and,
for PDF, by poppler `pdfsig`.

| Area | Status |
|---|---|
| CAdES sign explicit/implicit, SHA-1/256/384/512, policy, cosign, countersign tree/leafs | Done, verified (13 checks) |
| PAdES sign/cosign, ETSI.CAdES.detached and adbe.pkcs7.detached, visible text, policy | Done, verified (21 checks) |
| XAdES enveloping/detached/enveloped, cosign, countersign tree/leafs, policy, place, roles | Done, verified (28 checks) |
| FacturaE 3.1/3.0 | Done, verified (5 checks) |
| NONE (PKCS#1) | Done |
| Verification (integrity of CAdES/PAdES/XAdES/FacturaE) | Done, validates the Java golden signatures |
| Pre/post (triphase) split for CAdES, PAdES, XAdES, FacturaE | Done in the signers; protocol in M3 |
| PKCS#12, PKCS#11 (OpenSC/DNIe), NSS shared DB and Firefox profiles | Done (NSS tested with a temporary DB) |
| `afirma://` protocol: URL/XML params, versions, AF/SAF errors, DES/AES, servlet mode, sticky, filters | Done (unit + e2e tests) |
| wss WebSocket server (echo, idsession, async `#wait`/`getresult`) | Done (e2e over TLS, desktop smoke test under Xvfb) |
| Desktop app (protocol mode, dialogs, local signing, per-user install) | Done (Linux) |
| Triphase server `SignatureService` (all formats, HMAC, error codes) | Done; the official Java triphase clients sign against it |
| JSON batch server `/presign` `/postsign` (serial, concurrent, stoponerror, rollback) | Done; the official Java `BatchSigner.signJSON` works against it |
| StorageService / RetrieveService | Done |
| Triphase and JSON batch clients (desktop/CLI, `*tri` formats, `afirma://batch`) | Done (against our server; the Java server is not runnable offline) |
| CLI (`sign`, `cosign`, `countersign`, `listaliases`, `verify`, `batchsign` JSON) | Done; output and exit codes match the original (14 parity checks) |
| CLI extras: directory input (`-r`), `protocol <afirma://...>` headless | Done |
| Docker images `server` (33 MB) and `cli` (40 MB) | Done (`tests/docker/smoke.sh`) |
