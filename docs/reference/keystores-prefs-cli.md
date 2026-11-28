# Reference: keystores, filters, preferences, CLI, massive signing, configurator

Source analysed: `/www/autofirma/clienteafirma` (master `bd9254be70`). Paths relative to that repo.

## 1. Keystores

### 1.1 `AOKeyStore` (`afirma-core-keystores/.../keystores/AOKeyStore.java`)

| Enum | Display name | Provider type |
|---|---|---|
| WINDOWS | `Windows` | `Windows-MY` |
| APPLE | `Llavero de Mac` | `KeychainStore` |
| SHARED_NSS | `NSS` | `PKCS11` |
| PKCS12 | `PKCS#12 / PFX` | `PKCS12` |
| JAVA | `Java KeyStore / JKS` | `JKS` |
| PKCS11 | `PKCS#11` | `PKCS11` |
| SINGLE | `PKCS#7 / X.509` | `PKCS7` |
| MOZ_UNI | `Mozilla / Firefox (unificado)` | `PKCS11` |
| MOZ_UNI_WITH_OS | `Mozilla / Firefox (unificado) junto a almacen de SO` | `PKCS11` |
| JCEKS | `Java Cryptography Extension KeyStore (JCEKS)` | `JCEKS` |
| JAVACE | `Java KeyStore / JKS (Case Exact)` | `CaseExactJKS` |
| TEMD | `TEMD (Tarjeta del Ministerio de Defensa)` | `PKCS11` |
| WINADDRESSBOOK | `Windows / Internet Explorer (otras personas / libreta de direcciones)` | `Windows-ADDRESSBOOK` |
| WINCA | `Windows / Internet Explorer (CA intermedias)` | `Windows-ROOT` |
| CERES | `Tarjeta FNMT-RCM CERES` | `CERES` |
| DNIEJAVA | `DNIe y tarjetas FNMT-TIF` | `DNI` |
| KNOWN_SMARTCARDS | `Tarjetas inteligentes conocidas mediante PKCS#11` | `SMARTCARDS` |
| SMARTCAFE | `G&D SmartCafe con Applet PKCS#15` | `GDSCPKCS15` |
| CERES_430 | `Tarjeta FNMT-RCM CERES 4.30 o superior` | `CERES430` |

Default per OS: Windows -> WINDOWS, macOS -> APPLE, Linux -> SHARED_NSS, Solaris -> MOZ_UNI.
Fallback store: PKCS12 -> OS store; otherwise WINDOWS / APPLE / PKCS12.
Card drivers on top of OS store: DNIe, then CERES 4.30, then CERES (first found). Disable with env `AFIRMA_NSS_DISABLE_DNIE_NATIVE_DRIVER` / `AFIRMA_NSS_DISABLE_CERES_NATIVE_DRIVER`.
Shared NSS dirs (in order, must contain `key*.db`): `~/.pki/nssdb`, `~/snap/chromium/current/.pki/nssdb`, `/etc/pki/nssdb`.
PKCS#11 without library -> file chooser; missing file -> `La biblioteca '…' no existe`.

### 1.2 Store name resolution (`afirma-simple/.../SimpleKeyStoreManager.java`)
Case-insensitive display name -> registered PKCS#11 smartcard name -> `AOKeyStore.valueOf(name)`. From browser MOZ_UNI becomes MOZ_UNI_WITH_OS. Pref `defaultKeystore` (unless `default`). MOZ_UNI dropped without Firefox; WINDOWS/APPLE dropped on wrong OS. Library from `defaultLocalKeystorePath` for PKCS12/PKCS11.

### 1.3 `keystore` URL parameter (`afirma-core/.../protocol/UrlParameters.java`)
`keystore` (plain) or `ksb64` (Base64). Name = text before first `:` (trimmed); lib = text after first `:`. E.g. `PKCS12:/path/x.p12`, `PKCS11:/usr/lib/opensc-pkcs11.so`.

Store choice in protocol operations (first wins): last keystore selected in this run (in memory) -> `defaultKeystore` pref if `useDefaultStoreInBrowserCalls` -> URL store -> OS default.

Sticky: URL params `sticky`, `resetsticky`. With `sticky` and a cached key entry, reuse without dialog. Not kept on locked keystore.

### 1.4 Certificate filters (`afirma-keystores-filters/.../CertFilterManager.java`)
Keys (first match): `filter`, `filters`, `filters.1`, `filters.2`, ... Enumerated values OR-ed; criteria inside one value separated by `;` and AND-ed (sorted alphabetically so `keyusage.*` group).
Default (no filter): hide expired certificates.

| Prefix | Meaning |
|---|---|
| `disableopeningexternalstores` | hide "open other store" |
| `dnie:` | DNIe signing certificate |
| `ssl:<serialHex>` | DNIe signing cert matching subject SN of the given cert |
| `qualified:<serialHex>` | qualified certificate paired with given serial |
| `signingcert:` / `authcert:` | signing / authentication certs |
| `keyusage.digitalsignature:` `.nonrepudiation:` `.keyencipherment:` `.dataencipherment:` `.keyagreement:` `.keycertsign:` `.crlsign:` `.encipheronly:` `.decipheronly:` | `true` / `false` / `null`, merged into one pattern |
| `nonexpired:` / `nonexpired:<bool>` | hide expired |
| `sscd:` | qualified device |
| `subject.rfc2254:` / `issuer.rfc2254:` / `issuer.rfc2254.recurse:` | LDAP filter on DN |
| `subject.contains:` / `issuer.contains:` | case-insensitive substring of `X500Principal.toString()` |
| `thumbprint:<alg>:<hex>` | digest of DER |
| `policyid:<oid>,<oid>` | certificate policies |
| `pseudonym:` / `pseudonym:only` / `pseudonym:andothers` | pseudonym certs |
| `encodedcert:<b64>` | exact certificate |

Unknown: logged `Se omitira el filtro '…' por no estar reconocido`.
Auto-select: `mandatoryCertificate = headless=true || mandatoryCertSelection=false`; exactly one cert passing filters -> returned without dialog. No certs -> `No se han encontrado certificados validos en el almacen`; cancel -> `No se ha seleccionado certificado`.
UI prefs adding filters: `useOnlySignatureCertificates`, `skipAuthCertDnie`, `useOnlyAliasCertificates`.

## 2. Preferences

Java Preferences nodes `/es/gob/afirma/standalone/ui/preferences` (user + system), `/es/gob/afirma/standalone/ui/systempreferences`, `/es/gob/afirma/core/keystores`. Lookup: user -> system -> defaults (`/properties/preferences.properties`). Admin lock: `preferencesBlocked`, protected keys list.
Storage: Windows `HKCU\Software\JavaSoft\Prefs\es\gob\afirma\...`; Linux `~/.java/.userPrefs/...`, `/etc/.java/.systemPrefs`; macOS plist.

Defaults:
- General: `signatureHashAlgorithm=SHA256`, `confirmToSign=true`, `allowInvalidSignatures=false`, `secureConnections=true`, `secureDomainsList`, `massiveOverride=false`, proxy keys.
- Default formats: `defaultSignatureFormatPdf=PAdES`, `...Ooxml=CAdES`, `...Facturae=FacturaE`, `...Odf=CAdES`, `...Xml=XAdES`, `...Bin=CAdES`.
- XAdES: `xadesSignFormat=XAdES Detached`, `xadesMultisign=cosign`, policy and production place keys, `xadesSignerClaimedRole`.
- PAdES: `padesBasicFormat=ETSI.CAdES.detached`, `padesVisibleSignature=false`, `padesObfuscateCertInfo=true`, `allowShadowAttack=false`, `allowCertifiedPDF=false`, `padesCertificationLevel=0`, reason/city/contact, policy.
- CAdES: `cadesImplicitMode=true`, `cadesMultisign=cosign`, policy.
- FacturaE: policy 3.1 `http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf`, hash `Ohixl6upD6av8N7pEvDABhEL6hM=` (SHA1), role `Emisor`.
- Visible PDF: `pdfLayer2Text=Firmado por $$SUBJECTCN$$ el día $$SIGNDATE=dd/MM/yyyy$$ con un certificado emitido por $$ISSUERCN$$`, font family 0, size 12, style 0, color black, rotation 0.
- Keystore: `defaultKeystore=default`, `defaultLocalKeystorePath=`, `useDefaultStoreInBrowserCalls=false`, `showExpiredCerts=false`, `skipAuthCertDnie=true`.

## 3. AutoFirma CLI (`afirma-simple/.../CommandLineLauncher.java`)
Runs when there are arguments and the first does not start with `afirma://`.
Commands: `listaliases`, `sign`, `cosign`, `countersign`, `verify`, `batchsign` (plugins may add more). Help: `-help`.
Options: `-i`, `-o`, `-alias` / `-filter` (exclusive: "Las opciones '-alias' y '-filter' son excluyentes"), `-store`, `-format`, `-password`, `-algorithm` (`sha1|sha256|sha384|sha512`, default `sha512`), `-config` (properties in one line with literal `\n`), `-operation`, `-gui`, `-certgui`, `-preurl`, `-posturl`, `-hformat`, `-halgorithm`, `-r`, `-xml`.
Formats: `auto` (default), `xades`, `pades`, `cades`, `facturae`, `ooxml`, `odf`. `auto`: pdf -> pades, xml -> xades, else cades.
Stores: `auto`, `mac`, `windows`, `mozilla`, `dni`/`dnie`, `pkcs12:<file>`, `pkcs11:<lib>`; unknown -> `Tipo de almacen desconocido: %0`.
`-filter` must match exactly one certificate (`No se han encontrado certificados que se ajusten al filtro establecido` / more than one).
`countersign` reads `target=tree|leafs`. Invalid visible-signature position -> re-sign invisible.
`listaliases -xml` -> `<afirma><result>ok</result><response><alias>…</alias></response></afirma>`.
XML response: `<afirma><result>true|false</result><response><msg>…</msg><sign>B64</sign></response></afirma>`.
`batchsign`: `-i` batch XML, `-preurl`, `-posturl`, `-alias`/`-filter`, `-o`.
Exit 0 success / -1 error. Success message "La operacion ha terminado correctamente".

Verified with official 1.9 jar: `java -jar autofirma.jar sign -i doc.txt -o doc.csig -format cades -store pkcs12:user.p12 -password 1234 -alias testuser` works headless.

## 4. Massive / directory signing (`afirma-core-massive`)
Types `SIGN`, `COSIGN`, `COUNTERSIGN_ALL`, `COUNTERSIGN_LEAFS`. Log `result.log` (` - ` separator), default digest SHA-512. Output infix `.signed`, `.cosign`, `.countersign`; clash -> `(n)`; relative structure preserved.

## 5. Configurator / installer
- Generates CA `CN=Autofirma ROOT` and SSL cert `CN=127.0.0.1` (SAN IP 127.0.0.1, DNS localhost), RSA 2048, SHA256, 10 years. Files `autofirma.pfx` (password `654321`, alias `SocketAutoFirma`), `Autofirma_ROOT.cer`.
- Linux: `certutil -d sql:<db> -A -n "SocketAutoFirma" -i Autofirma_ROOT.cer -t "TCP,TCP,TCP"` in `~/.pki/nssdb` (+ snap chromium); Firefox profiles `-t "C,,"`; system CA via `update-ca-certificates`; `/etc/firefox/pref/AutoFirma.js` with `network.protocol-handler.expose.afirma=false`, `external.afirma=true`, `warn-external.afirma=false`, `app.afirma=/usr/bin/autofirma`; desktop file `MimeType=x-scheme-handler/afirma;`, `Exec=/usr/bin/autofirma %u`.
- Windows: CA into `Windows-ROOT`, Firefox via certutil or `security.enterprise_roots.enabled`; `HKCR\afirma` (`URL:Afirma Protocol`, `URL Protocol`, `shell\open\command = Autofirma.exe "%1"`).
- macOS: `security add-trusted-cert` to System keychain; `CFBundleURLSchemes` `afirma`.
- App dirs: Windows `%ALLUSERSPROFILE%\Autofirma`, Linux `~/.afirma/Autofirma`, macOS `~/Library/Application Support/Autofirma`.

## 6. Plugins
JARs with `/plugin.json` (info, permissions, menu, commands) in `<appdir>/plugins`; hooks `preSignProcess`, `postSignProcess`, inline processor, commands. Out of scope for now.

## 7. Message catalogs
Locales `es_ES`, `en_US`, `ca_ES`, `gl_ES`, `eu_ES`, `va_ES`. Main: `afirma-simple/src/main/resources/properties/{simpleafirmamessages,commandlinemessages,protocolmessages,...}`, `afirma-core-keystores/.../keystoremessages`, `afirma-core/.../coremessages`. Error-code classes: `afirma-core/.../core/ErrorCode.java`, `afirma-simple/.../SimpleErrorCode.java`, `KeyStoreErrorCode`, `PdfErrorCode`, `XAdESErrorCode`, `BatchErrorCode`, etc.
