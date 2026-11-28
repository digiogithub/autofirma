# Reference: original AutoFirma server side (triphase, batch, storage/retriever)

Source analysed: `/www/autofirma/clienteafirma` (master `bd9254be70`, 2026-10-19).
Paths are relative to that repository. Line numbers are approximate (±few lines).

## 0. Deployment units

| WAR module | Servlets -> URL pattern |
|---|---|
| `afirma-server-triphase-signer` (version 2.9.1) | `SignatureService` -> `/SignatureService`, `JSONBatchPresigner` -> `/presign`, `JSONBatchPostsigner` -> `/postsign`, `VersionService` -> `/version` |
| `afirma-signature-storage` | `StorageService` -> `/StorageService` |
| `afirma-signature-retriever` | `RetrieveService` -> `/RetrieveService` |
| `afirma-server-simple-webstart` | `AutoFirmaJnlpService` -> `/autofirmajnlp` |

No server for the legacy XML batch exists in the repo (client still supports it).

## 1. Triphase `SignatureService`

File: `afirma-server-triphase-signer/src/main/java/es/gob/afirma/triphase/server/SignatureService.java`.

### Request parsing (209-239)
- Any HTTP method. Only the **body** is read (query string ignored: GET with query -> `ERR-1`).
- Body decoded UTF-8, split on `&`, each piece split at first `=`; value URL-decoded (UTF-8). Later duplicate key wins.
- Body read failure -> `sendError(400)`.

### Response headers
`Access-Control-Allow-Origin: <config>`, `Content-Type: text/plain;charset=utf-8`.

### Parameters
| Param | Meaning |
|---|---|
| `op` | `pre` / `post` (case-insensitive) |
| `cop` | `sign` / `cosign` / `countersign` (validation case-insensitive, post branch case-sensitive) |
| `format` | `CAdES`, `XAdES`, `PAdES`, `CAdES-ASiC-S`, `XAdES-ASiC-S`, `FacturaE`, `NONE` (PKCS#1), `auto` |
| `algo` | optional, default `SHA512withRSA`; `MD*` -> ERR-20; combined with key algorithm (`composeSignatureAlgorithmName`) |
| `cert` | comma-separated chain, each element URL-safe Base64 DER |
| `doc` | document id for the DocumentManager (optional) |
| `params` | Base64 (URL-safe tolerated) of Java `.properties` text (extraParams) |
| `session` | post only: URL-safe Base64 of TriphaseData XML (trimmed) |

### Server-side adjustments to extraParams
- `validatePkcs1` removed; `headless=true` forced; `ExtraParamsProcessor.expandProperties`.
- `target` (`tree` / default `leafs`) for countersign; `checkSignatures` enables checking.
- XAdES `mode=explicit` + `cop=sign`: document replaced by SHA1 digest, `mimeType=hash/sha1`.
- PAdES: `allowShadowAttack`, `pagesToCheckShadowAttack` capped by config.

### PRE response
URL-safe Base64 (padding kept) of this XML, no trailing newline (TriphaseData.java:419-460, exact whitespace):

```
<xml>\n <firmas format="FMT">\n  <firma Id="ID" signid="SID">\n   <param n="KEY">VALUE</param>\n  </firma>\n </firmas>\n</xml>
```

- `format` / `signid` attributes only if non-null. Params in HashMap order, values not escaped.
- Param keys: `PRE` (standard Base64), `NEED_PRE`, `NEED_DATA`, `PK1`, `BASE` (XAdES), `HMAC`, `CACHE_ID`.
- Parser needs a root whose first child element is `firmas`; reads `Id`, `signid`, `param@n`; trims text.

### POST
- Parse `session`, verify HMAC if configured, post-process, `docManager.storeDocument(docId, chain, signed, extraParams)` (`format` added to extraParams if absent).
- Response `OK NEWID=<newDocId>` + line separator (`println`).
- Unknown `op` -> `ERR-11...`. Other exception -> HTTP 500 `No se pude contestar a la peticion: <e>`.

### HMAC integrity (when `verification.key` non-empty)
`HmacSHA256(key=verification.key UTF-8)` over `PRE` (UTF-8) || key (UTF-8) || DER of `cert[0]`; stored as `HMAC` param in standard Base64. Client deletes `PRE` unless `NEED_PRE=true`.

### Cache (`cacheEnabled=true`)
Pre stores the original document and adds `CACHE_ID` to the first TriSign; post reads document by `CACHE_ID` before `doc`.

### Errors (`triphase/server/ErrorManager.java`)
`"ERR-" + n + ": " + msg`; with requestor code `"ERR-" + n + ":" + code + ": " + msg`. Many call sites append `": " + exception`.

| n | message |
|---|---|
| 1 | No se ha indicado la operacion a realizar |
| 2 | No se ha indicado el identificador del documento |
| 3 | No se ha indicado el algoritmo de firma |
| 4 | No se ha indicado el formato de firma |
| 5 | No se ha indicado el certificado de usuario |
| 6 | El formato de los parametros adicionales suministrados es erroneo |
| 7 | El certificado de usuario no esta en formato X.509 |
| 8 | Formato de firma no soportado |
| 9 | Error realizando la prefirma |
| 10 | Error al almacenar el documento |
| 11 | Operacion desconocida |
| 12 | Error realizando la postfirma |
| 13 | No se indicado una sub-operacion valida a realizar (firma, cofirma,...) |
| 14 | Error al recuperar el documento |
| 15 | El formato de los datos de sesion suministrados es erroneo |
| 16 | Error al generar el codigo de verificacion de las firmas |
| 17 | Error al comprobar el codigo de verificacion de las firmas |
| 18 | Error de integridad en la firma |
| 19 | El formato de los datos de operacion suministrados es erroneo |
| 20 | Algoritmo de firma no soportado |
| 21 | Se requiere intervencion del usuario (`ERR-21:<requestorCode>: ...`) |

Validation order: `op` -> `cop` (13) -> `format` (4) -> `params` (6) -> `session` -> `cert` (5/7) -> document (14) -> `algo` (20) -> format processor (8).

Quirk: ERR-14 is printed as `AOTriphaseException.toString()`:
`es.gob.afirma.core.signers.AOTriphaseException: Error al recuperar el documento (300422: ERR-14 en la prefirma: Error al recuperar el documento)` (does not start with `ERR-`).

### Client handling
- Response <= 8 bytes: malformed. Starts with `ERR-` -> error, parsed on `:` (code, exception class, message); `ERR-21:` special.
- Else URL-safe Base64 decode -> TriphaseData.
- Post: trimmed response must start with `OK`; `substring("OK NEWID=".length)` URL-safe Base64 decoded.

### Client request
- `url?op=pre&cop=..&format=..&algo=..&cert=..&doc=..[&params=..]`; post adds `&session=..` (`doc` after `params`/`session`). Values not percent-encoded. For POST everything after `?` is the body (`application/x-www-form-urlencoded`), `Origin` header set.
- `doc` = URL-safe Base64 of data; `cert` URL-safe Base64 joined with `,` (only first if `includeOnlySignningCertificate=true`); `params` = `Properties.store` output, URL-safe Base64, `serverUrl`/`documentId` removed.
- Client signs each `PRE` (standard Base64) and adds `PK1` (standard Base64).

### VersionService
GET only; prints classpath `/version` (`@project.version@ - @current.date@`, `yyyy-MM-dd hh:mm`). No content type, no CORS.

### Document managers
- **SelfishDocumentManager** (default): `getDocument` decodes `doc` (URL-safe -> standard); `storeDocument` returns URL-safe Base64 of the signature (so `NEWID` is the signature).
- **FileSystemDocumentManager**: keys `docmanager.filesystem.indir|outdir|overwrite|maxDocSize` (legacy `indir`, `outdir`, `overwrite`). `dataRef` <= 150 chars, **standard** Base64 filename inside indir; traversal/symlink/non-file rejected. Output name: strip extension, `.csig` (CAdES), `.xsig` (xades*), `.asics` (*-ASiC-S), else original extension. Returns standard Base64 of filename. `rollback` deletes the file in indir. Messages: "El nombre Base 64 del fichero excede el tamano prefijado", "No se puede cargar el documento, no existe", "Ya existe un fichero con el nombre de salida indicado".
- Loaded by class name: `(Properties)` constructor, else no-arg + `init`.

### FileSystemCacheManager
`cache.tmpDir` (else `java.io.tmpdir/triphaseSignTemp`), `cache.expTime` (60000 ms), `cache.maxUseToCleaning` (100; sample 300). Ids: 24 random bytes URL-safe Base64 no padding; ids > 60 rejected; read-once.

### Config `tps_config.properties`
Directory from Java system property `clienteafirma.config.path`, fallback classpath. `${sysprop}` expansion. Startup fails if `document.manager` missing.
Keys: `Access-Control-Allow-Origin` (`*`), `xml.provider.apache`, `document.manager`, `document.cache.manager`, `verification.key`, `cacheEnabled`, `maxPagesToCheckShadowAttack` (10 / `all`), `tmpdir`, `concurrent.enable`, `concurrent.timeout` (30 s), `concurrent.maxsigns` (10), `batch.maxDocuments`, `batch.maxSize`, `batch.maxReferenceSize` (0 = unlimited), `cache.*`, `docmanager.filesystem.*`.

## 2. JSON batch (server)

### Request parsing (`RequestParameters.java`)
GET: `getParameter` (URL-decoded). Other methods: body split on `&` / first `=`, **not URL-decoded**. Piece without `=` -> `IllegalArgumentException("La peticion no esta bien formada")`.

### `/presign`
Params `json` (URL-safe Base64 batch JSON), `certs` (URL-safe Base64 DER joined with `;`).
Errors (`sendError`):
- 400 "No se ha recibido una definicion de lote en el parametro json"
- 400 "El lote de firma no cumple con los requisitos establecidos en servidor"
- 400 "La definicion de lote es invalida: " + e
- 400 "No se ha recibido la cadena de certificados del firmante en el parametro certs"
- 400 "La cadena de certificados del firmante es invalida: " + e
- 500 "Error en el preproceso del lote: " + e

Success (`application/json;charset=UTF-8`):
```json
{"td":{"format":"<batch format>","signs":[{"format":"...","signinfo":[{"id":"..","signid":"..","params":{"PRE":"..","NEED_PRE":"true","HMAC":".."}}]}]},
 "results":[{"id":"..","result":"ERROR_PRE|SKIPPED","description":"..."}]}
```
`td` only if there are trisigns; `results` only if errors. Batch without top-level `format` -> NPE -> 500.

### `/postsign`
Params `json`, `certs`, `tridata` (URL-safe Base64 of `{"format"?, "signinfo":[{"id","signid"?,"params":{...,"PK1":..}}]}`; `signs[].signinfo` also accepted).
Errors: 400 "No se ha recibido el resultado de las firmas cliente en el parametro tridata", 400 "El JSON de firmas cliente es invalido: " + e, 500 "Error en el postproceso del lote: " + e, plus json/certs errors.
Success, built by hand:
`{"signs":[{"id":"X", "result":"DONE_AND_SAVED"}, {"id":"Y", "result":"ERROR_POST", "description":"..."}]}` (`", "` separators, only `\` and `"` escaped).

### Batch JSON fields
- Top: `stoponerror` (bool, string `"true"` accepted), `algorithm` (`SHA1|SHA256|SHA384|SHA512`, legacy `SHAxwithRSA`/`SHAxwithECDSA`, typo `SHA284withECDSA`), `format` (`CAdES|XAdES|PAdES|FacturaE|NONE|CAdES-ASiC-S|XAdES-ASiC-S`, case-insensitive), `suboperation` (`sign|cosign|countersign`), `extraparams` (Base64 properties), `singlesigns` (required). `concurrenttimeout` documented but not read.
- Singlesign: `id` (required), `datareference` or `result` (+`description`), optional `format`, `suboperation`, `extraparams` (replaces global entirely). Server forces `headless=true`, `SignatureId=<id>`. Pre-processor removes `profile`. `target` for countersign.
- Limits `batch.maxSize` (JSON bytes), `batch.maxDocuments`, `batch.maxReferenceSize` -> SecurityException.
- `datareference` resolved only via `documentManager.getDocument(dataRef, certs, extraParams)`.

### Result states
`NOT_STARTED, DONE_AND_SAVED, DONE_BUT_NOT_SAVED_YET, DONE_BUT_SAVED_SKIPPED, DONE_BUT_ERROR_SAVING, ERROR_PRE, ERROR_POST, SKIPPED, SAVE_ROLLBACKED`.

### Pre per sign
Get document ("No se ha podido recuperar el documento a firmar" / "Se excedio el limite establecido de tamano de documento"), format pre-processor (PAdES: `allowShadowAttack=false`), HMAC, `CACHE_ID`. Error -> `ERROR_PRE` with message.

### Post per sign
Select TriSigns by `Id`/`signid` == sign id; document from cache or manager; HMAC check and (sign only) PK1 verification ("Error en la verificacion de los PKCS#1 de las firmas recibidas"); post-process; save (`SaveDataException("No se pudo guardar la firma")`).

### Serial / concurrent
- Serial: pre error + `stoponerror` -> rest `SKIPPED`. Post: save failure -> `DONE_BUT_ERROR_SAVING`, others `ERROR_POST`. Quirk: after an error later signs stay `NOT_STARTED`. `stoponerror` rolls back saved signs -> `SAVE_ROLLBACKED`.
- Concurrent: pool `concurrent.maxsigns`, timeout `concurrent.timeout`. Phases: post-process into TempStore (`DONE_BUT_NOT_SAVED_YET`), save (`DONE_AND_SAVED` / `DONE_BUT_ERROR_SAVING` "Error al almacenar la firma del documento"), rollback. Sign without TriSign -> `ERROR_PRE` "Error en la prefirma".
- TempStore file name `URLsafeB64(SHA1(signId)) + "." + batchId` (random UUID per request); cleaner every 1000 retrieves, files > 5 min.

## 3. Batch client (`afirma-crypto-batch-client/.../BatchSigner.java`)
JSON flow:
1. Batch must contain `algorithm`.
2. POST presign `json=<URLsafeB64(batch)>&certs=<URLsafeB64 certs joined by ;>` (not percent-encoded).
3. Parse `td` and `results`. Neither -> `{"signs":[]}`; no `td` -> `{"signs":[...presign errors]}`.
4. Presign errors: rewrite failed singlesigns (remove `datareference`, `format`, `suboperation`, `extraparams`; add `result`, `description`).
5. Local PKCS#1 per TriSign: decode `PRE`, sign with `<digest>with<keyAlg>`, add `PK1`, drop `PRE` unless `NEED_PRE=true`.
6. POST postsign `json=..&certs=..&tridata=URLsafeB64({"format"?, "signinfo":[...]})`.
7. Return response body.
Error mapping: HTTP 400 -> INVALID_PARAMS, other 4xx -> COMMUNICATION, 5xx -> third party.

Legacy XML batch: `xml=<URLsafeB64>&certs=..` to presign, raw TriphaseData XML response, post `tridata=URLsafeB64(xml)`; `algorithm` on `<signbatch>` root.

## 4. Storage / Retriever

### StorageService
- `Access-Control-Allow-Origin: *`, `text/plain;charset=utf-8`. `GET ?op=check` -> `OK\n`.
- GET via `getParameter` (`op`, `v`, `id`, `dat`). POST body split on `&`/`=`, no URL-decoding of `op`/`v`/`id`; `dat` URL-decoded later.
- Order: no `op` -> ERR-00; no `v` -> ERR-20; `op != put` -> ERR-01; no `id` -> ERR-05; `id` with `.`, `/`, `\` -> ERR-06; empty `dat` -> file content `ERR-02:=...`; too large (`maxFileSize`) -> file content `ERR-07:=...`; write failure -> ERR-18.
- Success: `OK` without newline. Errors with `println`. File `tmpDir/<id>` holds URL-decoded `dat`. Expired files purged after each request (unless debug).
- Error format `"ERR-xx:=" + msg`: ERR-00 "No se ha indicado código de operación", ERR-01 "Código de operación no soportado", ERR-02 "No se han proporcionado los datos de la operación", ERR-05 "No se ha proporcionado un identificador para los datos", ERR-06 "El identificador para los datos es inválido", ERR-07 "Los datos solicitados o enviados son inválidos", ERR-18 "No se ha podido enviar la firma generada a la Web de origen", ERR-20 "No se ha indicado la versión de la sintaxis de la operación", fallback "Error genérico".

### RetrieveService
`getParameter` only. Order: no `op` -> ERR-00; `op=check` -> `OK\n`; no `v` -> ERR-20; `op != get` -> ERR-01; no `id` -> ERR-05; bad id -> ERR-06; missing/expired/symlink -> ERR-06 (file deleted). Else `println(content)` and delete (unless debug). Read error -> ERR-07.

### Config `intermediate_config.properties`
Same `clienteafirma.config.path` lookup. Keys `tmpDir` (must exist), `expTime` (60000 ms), `maxFileSize` (storage, 0 = unlimited), `debug`.

## 5. Webstart (`AutoFirmaJnlpService`)
Params `cp`, `arg`, `os`; JNLP template placeholders `%OSJAR%`, `%CODEBASE%`, `%ARGUMENT%`. Out of scope.

## 6. Build
Maven WARs, Servlet API 2.5, JDK 1.8 baseline, `org.json:json`, Apache xmlsec. Configuration only via JVM system properties.

## Quirks to preserve
- SignatureService URL-decodes body values; batch servlets and Storage POST do not.
- PRE response URL-safe Base64; `PRE`/`PK1`/`HMAC` standard Base64.
- FileSystemDocumentManager reads docid as standard Base64 although clients send URL-safe.
- Trailing newline on `OK NEWID=` and retrieve output; none on PRE response and storage `OK`.
- ERR-14 not prefixed with `ERR-`.
