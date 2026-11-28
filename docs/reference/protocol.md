# Reference: web invocation wire protocol (afirma://, WebSocket, socket, servlets, AutoScript.js)

Source analysed: `/www/autofirma/clienteafirma` (master `bd9254be70`). Read from source, not yet run.
AutoScript: `afirma-ui-miniapplet-deploy/src/main/webapp/js/autoscript.js` (VERSION 1.10.1, VERSION_CODE 4).

Main files:
- `afirma-core/src/main/java/es/gob/afirma/core/misc/protocol/` (`UrlParameters*.java`, `ProtocolInvocationUriParser*.java`, `ProtocolVersion.java`)
- `afirma-core/.../misc/http/DataDownloader.java`
- `afirma-simple/src/main/java/es/gob/afirma/standalone/protocol/` (`ProtocolInvocationLauncher*.java`, `AfirmaWebSocketServer*.java`, `WebSocketServerOperationHandler.java`, `ServiceInvocationManager.java`, `CommandProcessorThread.java`, `IntermediateServerUtil.java`, `ActiveWaitingThread.java`, `NativeSignDataProcessor.java`, `SecureSocketUtils.java`)
- `afirma-crypto-cipher2/.../ciphers/` (`AesServerCipher`, `DesServerCipher`)
- `afirma-simple/src/main/resources/properties/protocolmessages/protocolmessages_es_ES.properties`

## 1. `afirma://` URL scheme

### Parsing
- Must start with `afirma://` or `getresult?`, else `SAF_02`.
- After first `?`: split `&`, then first `=`; values `URLDecoder.decode(UTF-8)` (`+` -> space, hence URL-safe Base64).
- Operation = host part; prefixes accept `?` and `/?`: `websocket`, `service`, `batch`, `selectcert`, `save`, `signandsave` (tested before `sign`), `sign`, `cosign`, `countersign`, `load`. Else `SAF_04`.
- Process exits after the operation unless URL starts with `afirma://websocket`.

### Launcher parameters
- `idsession`: alphanumeric only (else ignored). JS generates 20 chars.
- `ports`: comma-separated ints. Default WebSocket port **63117**.
- `v`: protocol version `N` or `N.M` (missing/invalid -> 0). `SUPPORTED_PROTOCOLS = {4.1, 3, 2, 1}`; compatibility by major only; 0 not compatible.
- `jvc`: JS version code (default 1). `jvc > 3` and `v=4` -> 4.1. `jvc > 3` -> async WebSocket.
- `mcv`: minimum client version; higher than app -> `SAF_41` / `AF500005`.
- `dlgload=false`: hide loading dialog.

### Common parameters (`UrlParameters.java`)
- `dat`: data. With `gzip=true`: Base64 + gunzip. `http(s)://`/`ftp://` -> download. `file:/` rejected. Base64 (URL-safe tolerated) -> decode. Else raw UTF-8.
- `fileid` + `rtservlet`: fetch data from retriever when `dat` absent.
- `stservlet`: storage URL, required when `id` present (non-socket).
- Servlet URL validation: http/https only, host not `localhost`/`127.0.0.1` (`SAF_13`), no `?` or `=`.
- `key`: DES key, exactly 8 chars -> cipher `{algo:"DES", key}`.
- `cipher`: Base64 JSON; if `key` also present, `,legacydes:"<key>"` spliced in.
- `aw=true`: active waiting, posts `#WAIT` to storage every 10 s.
- `servicetimeout`: int >= 0. `appname`: URL-decoded twice.
- `keystore` (plain) / `ksb64` (Base64) `NAME[:lib]`.
- `properties`: Base64 (URL-safe tolerated) of Java properties (extraParams); invalid -> empty.
- `id`: servlet session id, <= 20 chars `[a-z0-9]` (falls back to `fileid`).
- `ver`: protocol version in servlet mode (default `0`, effectively required).
- `sticky`, `resetsticky`.

### Per operation
- `sign` / `cosign` / `countersign`: required `format`, `algorithm` (`SHA1|SHA256|SHA384|SHA512`, `SHAxwithRSA`, `SHAxwithECDSA`). Missing -> `SAF_03`.
- `signandsave`: + `cop` (`sign|cosign|countersign`), `filename` (no `\/:*?"<>|`).
- `batch`: `batchpresignerurl`, `batchpostsignerurl` (unless `localBatchProcess=true`), `needcert`, `jsonbatch`, `sticky`, `resetsticky`, `properties`, `ver`, `appname`; `dat` = batch JSON/XML Base64.
- `selectcert`: `id`, `ver`, `sticky`, `resetsticky`, `properties`, `ksb64`.
- `save`: `dat` or `fileid`, `title`, `filename`, `exts` (no `\/:*?"<>|; `), `desc`.
- `load`: `ver`, `multiload`, `title`, `exts`, `desc`, `filePath`.

### XML form (config fetched from retriever)
`<OP><e k="key" v="urlencoded value"/>...</OP>`; root name = operation (`op` -> sign); values URL-decoded.

## 2. Local channels

### A. WebSocket (current)
- Launch: `afirma://websocket?ports=P1,P2,P3&v=4&jvc=4&idsession=ID[&dlgload=false]`.
- Majors 3 and 4 only. v4 server `AfirmaWebSocketServerV4Sup`, v3 `AfirmaWebSocketServer`.
- **wss only**, TLS (`TLSv1` context), key `autofirma.pfx` (PKCS#12, password `654321`). Binds all interfaces; ports tried in order.
- Timeouts: 30 s without first message -> exit; connection-lost 60 s (240 s for `afirma://batch?`); first client close -> exit.
- V4: remote address must be `127.0.0.1` (else `EXTERNAL_REQUEST` AF420001; `::1` rejected). `idsession` = text after `idsession=` up to `&` or end (strip `@EOF`); mismatch -> `SAF_46` / AF620010.
- Echo: `echo=-idsession=<ID>@EOF` -> `OK`.
- Operation: whole `afirma://op?...` URL in one text frame.
- Async (`jvc > 3`): server replies `#wait`, runs operation; client polls `getresult?idsession=<ID>` every 2 s; `#wait` while running, then result.
- Sync: result directly.

### B. Legacy TLS socket (`afirma://service`)
- Majors 1, 2, 3 only (JS sends v=4: reported incompatible, to verify).
- `SSLServerSocket` same pfx; 90 s idle timeout; remote must be loopback.
- Reads until `@EOF`; command by `indexOf`: `cmd=`, `echo=`, `fragment=`, `firm=`, `send=`.
- JS POSTs to `https://127.0.0.1:PORT/afirma`.

| Command | Body | Reply |
|---|---|---|
| Echo | `echo=-idsession=ID@EOF` | `OK` |
| Command | `cmd=<b64url(afirma URL)>idsession=ID@EOF` | number of parts / `SAVE_OK` / `CANCEL` |
| Fragment | `fragment=@i@n@<b64url(chunk)>idsession=ID@EOF` | `MORE_DATA_NEED` / `OK` |
| Execute | `firm=idsession=ID@EOF` | number of parts |
| Download | `send=@k@n idsession=ID@EOF` | chunk k (1,000,000 chars) |

Response: `HTTP/1.1 200 OK\nConnection: close\nPragma: no-cache\nServer: Cliente @firma\nContent-Type: text/html; charset=utf-8\nAccess-Control-Allow-Origin: *\n\n<b64url(reply)>`. OOM -> `MEMORY_ERROR`.

### C. Intermediate servlet mode (mobile, forced `setForceWSMode(true)`, old browsers)
- Defaults `<origin>/afirma-signature-storage/StorageService`, `/afirma-signature-retriever/RetrieveService`.
- Page builds `afirma://op?...&ver=4&id=<20>&key=<8 digits>&cipher=<b64 json>&stservlet=..&aw=true` (`encodeURIComponent`). Android: `intent://op?...#Intent;scheme=afirma;package=es.gob.afirma;end`.
- AES cipher JSON from JS: `{"algo":"AES","key":b64(32B),"iv":b64(16B),"legDes":"<8 digits>"}`.
- URL > 2000 chars: page builds XML form, DES-encrypts, PUTs under `fileid`, opens `afirma://op?jvc=..&fileid=F&rid=ID&rtservlet=..&stservlet=..&key=..&cipher=..`.
- Client fetches `op=get&v=1_0&id=fileid` (POST body), reply starting `err-` = error, decipher.
- Result upload: POST `op=put&v=1_0&id=<id>&dat=<result>` (not URL-encoded).
- Page polls every 3 s (desktop) / 4 s (mobile), 10/15 iterations; `ERR-06` keep polling; `#WAIT` resets.
- DES: `DES/ECB/NoPadding`, 8 ASCII key bytes, zero padding; output `"<padLen>.<b64url>"`. AES: `AES/CBC/PKCS5Padding`, output b64url, fallback `legacydes`. Each `|` field encrypted separately.

## 3. Responses
- sign/cosign/countersign/signandsave: `b64url(cert)|b64url(signature)[|b64url(extraJSON)]` (extra `{"filename":"..."}` for major >= 3), or each field encrypted.
- selectcert: `b64url(cert)`.
- batch: `b64std(result)|b64std(cert)` (cert when `needcert`).
- save: `OK` (`SAVE_OK` in socket mode). load: `name:b64std(data)` joined by `|`.
- Cancel: `CANCEL`; protocol >= 4.1: `err-11:=AF500001 - Operacion cancelada por el usuario`.
- Errors >= 4.1: `err-00:=AF<6 digits> - <description>`. Older: `SAF_xx: <message>` (unmapped -> SAF_53).
- Control strings: `OK`, `#wait`, `#WAIT`, `MEMORY_ERROR`, `MORE_DATA_NEED`, `SAVE_OK`.

### SAF codes
| Code | Message |
|---|---|
| SAF_00 | No se han podido leer los datos a firmar |
| SAF_01 | La URL recibida es nula |
| SAF_02 | Protocolo no soportado |
| SAF_03 | Error en los parámetros de entrada |
| SAF_04 | Operación no soportada. Compruebe que dispone de la última versión de Autofirma. |
| SAF_05 | No se ha podido guardar los datos |
| SAF_06 | Formato de firma no soportado |
| SAF_08 | Error accediendo al almacén de claves y certificados |
| SAF_09 | Error realizando la firma electrónica |
| SAF_11 | Error en el envio del resultado de la operación. |
| SAF_12 | Error en el cifrado de los datos a enviar |
| SAF_13 | Se ha pedido acceso a una dirección local, pero por seguridad se ha bloqueado el acceso |
| SAF_14 | aplicación obsoleta |
| SAF_15 | Error en el descifrado de los datos |
| SAF_16 | Error al recuperar los datos del servidor intermedio |
| SAF_17 | Los datos proporcionados no son una firma electrónica reconocida |
| SAF_18 | Error al descodificar el certificado de firma |
| SAF_19 | No hay ningun certificado válido en su almacén |
| SAF_20 | Error en el procesado del lote de firma. |
| SAF_21 | La versión de Autofirma instalada no es compatible con este trámite |
| SAF_23 | política de firma no válida |
| SAF_25 | Error en la lectura de los datos a cargar. |
| SAF_26 | Error en la comunicación con el servicio de firma de lotes. |
| SAF_27 | El servicio informó de un error durante la firma del lote. |
| SAF_28 | no es un PDF |
| SAF_29 | XAdES Enveloped solo XML |
| SAF_30 | formato de datos no adecuado |
| SAF_31 | no es objeto de firma |
| SAF_32 | factura ya firmada |
| SAF_33 | contraseña PDF |
| SAF_34 | PDF firmas no registradas |
| SAF_35 | PDF certificado |
| SAF_38 | no es factura electrónica |
| SAF_39 | firma de entrada no válida |
| SAF_41 | requiere versión más reciente |
| SAF_43 | Error durante la firma visible del PDF. |
| SAF_44 | firma sin datos |
| SAF_45 | No se pudo abrir un socket |
| SAF_46 | Id de sesión inválido |
| SAF_48 | PDF shadow attack |
| SAF_49 | LTS |
| SAF_51 | El tipo de clave del certificado no está soportado. |
| SAF_52 | El almacen de claves esta bloqueado |
| SAF_53 | Error desconocido |

Exact texts: copy from `protocolmessages_es_ES.properties` and mapping in `ErrorManager.java:149-270` when implementing.

## 4. AutoScript.js
- API: `sign`, `coSign`/`cosign`, `counterSign`, `createBatch`, `addDocumentToBatch`, `setLocalBatchProcess`, `signBatchProcess` (JSON), `signBatch` (XML), `selectCertificate`, `signAndSaveToFile`, `saveDataToFile`, `getFileNameContentBase64`, `getMultiFileNameContentBase64`, `getCurrentLog`, `checkTime`, `setKeyStore`, `setForceWSMode`, `setServlets`, `setPortRange`, `setStickySignatory`, `setLocale`, `setMinimumClientVersion`, `setAppName`, `setServiceTimeout`, `enableProgressDialog`, `cargarAppAfirma`.
- Mode: forceWSMode or mobile -> servlet; WebSocket supported (not IE, not Firefox <= 60) -> WebSocket; else socket; else servlet.
- Ports: 3 random in [49152, 65535] (or `setPortRange`).
- WebSocket flow: launch, wait 3 s, `new WebSocket("wss://127.0.0.1:"+port)` each port every 2 s up to 15 attempts; echo; operation URL.
- Message: `afirma://<op>?` + `key=value&...`; null skipped; `properties`, `ksb64`, `dat` URL-safe Base64, not URI-encoded.
- sign params: `op, idsession, algorithm, format, properties, ksb64, sticky, [resetsticky], appname, dat, [servicetimeout]`.
- batch params: `batchpresignerurl, batchpostsignerurl, properties, ksb64, sticky, appname, needcert=true, dat, [jsonbatch=true, localBatchProcess=true]`.
- Response parsing: `CANCEL`, `#wait`, `err-XX:=CODE - msg`, `MEMORY_ERROR`, `SAF_*`, `NULL`; sign split on `|`; batch `JSON.parse(b64decode)`.
- Sticky in servlet mode: adds `filters=encodedcert:<cert>` and `headless=true`.

## 5. Reported inconsistencies (to verify against the running original)
- Socket mode with v=4 from this JS rejected by `ServiceInvocationManager` (majors 1-3).
- v3 WebSocket server launches with version 0 (would fail compatibility).
- AES cipher: JS sends `legDes`, Java reads `legacydes` (works because `key` is also sent).
- JS `appname` inverted condition.
- Base64 mixed: sign/selectcert URL-safe; batch/load standard.
- Async results keyed by server session id.
