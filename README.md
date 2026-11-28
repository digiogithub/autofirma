# autofirma-tauri

Base modular para una futura aplicación de firma digital con Tauri + Rust.

## Arquitectura

- `src-tauri/src/commands/`: superficie de comandos invocables (keystore, sign, cosign, browser).
- `src-tauri/src/commands/workflow.rs`: flujo de firma/cofirma por archivo o directorio con detección automática.
- `src-tauri/src/crypto/`: lógica criptográfica desacoplada (`cades`, `pdf`).
- `src-tauri/src/keystore/`: acceso a almacenes (`pkcs12`, `system`).
- `src-tauri/src/protocol/`: protocolo externo (`websocket`, `parser`).
- `src-tauri/src/models/`: tipos de entrada/salida serializables (`serde`).
- `src-tauri/src/error.rs`: errores de dominio unificados.
- `dist/`: frontend Tauri (HTML/CSS/JS) minimalista estilo japonesa.

## Estado por fases

1. **Fase 1:** esqueleto modular y superficie de comandos.
2. **Fase 2 (actual):**
	 - Carga real de PKCS#12 (`.p12/.pfx`) con password.
	 - Inspección real de certificado (Subject CN, serial hex y alias lógico).
	 - Firma criptográfica real RSA PKCS#1 v1.5 para documento (entrada base64) con:
		 - `SHA256withRSA`
		 - `SHA512withRSA`
	 - Cofirma documental interna mediante contenedor JSON base64 (lista de firmas + metadata).
	 - Firma PDF nativa en Rust (sin bridge Java), embebiendo metadata interna de firma/cofirma en el propio PDF.
	 - Cofirma PDF nativa en Rust añadiendo entradas al contenedor interno (`cosign_pdf`).
3. **Fase 3 (actual):** integración navegador vía WebSocket local (127.0.0.1), parser robusto y bridge con enrutado a comandos de firma/cosign/keystore.
4. **Fase 4 (actual):** frontend Tauri minimalista para operación interactiva de firma/cofirma.

## Limitaciones actuales (importante)

- **No** se genera CAdES/CMS completo todavía (la cofirma se representa en un contenedor interno JSON base64).
- **No** se genera PAdES interoperable completo todavía (la firma PDF usa contenedor interno nativo con hash + firmas, embebido en el PDF).
- El contenedor interno está pensado para interoperabilidad interna en esta fase, no como formato final de intercambio externo.
- Las opciones de firma visible/imagen de PDF se almacenan en metadata del flujo (`pdf_options`) para preparar la integración PAdES real.

## Troubleshooting PKCS#12

Si al cargar un `.p12/.pfx` ves un error similar a:

- `Algorithm (RC2-40-CBC), unsupported`

significa que el contenedor usa cifrado legacy. El backend ahora reintenta automáticamente habilitando el provider `legacy` de OpenSSL para poder abrirlo.

Si aun así falla:

- verifica que la contraseña sea correcta,
- vuelve a exportar el certificado en formato PKCS#12 moderno (por ejemplo AES-256) desde el almacén origen.

## Compilación rápida

- Compilación base (sin runtime Tauri): `cargo check -p autofirma-tauri`
- Compilación con Tauri (cuando entorno esté listo): `cargo check -p autofirma-tauri --features tauri-app`

## Ejecutar la app con frontend Tauri

- Desarrollo/depuración con UI: `cargo run -p autofirma-tauri --features tauri-app`
- Binario compilado (debug): `./target/debug/autofirma-tauri`

## ¿Dónde queda la app compilada?

- Si ejecutas `cargo build -p autofirma-tauri --features tauri-app`, el binario queda en:
	- `target/debug/autofirma-tauri`
- Si ejecutas `cargo build -p autofirma-tauri --features tauri-app --release`, quedará en:
	- `target/release/autofirma-tauri`

Para lanzar la app compilada en debug directamente:

- `./target/debug/autofirma-tauri`

Si necesitas instalador/paquete (AppImage, deb, rpm, etc.), usa el flujo de bundling de Tauri (y activa `bundle.active` en `src-tauri/tauri.conf.json`).

## Frontend de firma/cofirma (minimalista)

La UI permite:

- Indicar ruta de entrada manualmente (archivo o directorio).
- Arrastrar y soltar archivo/directorio (drag&drop).
- Seleccionar certificado PKCS#12 y verificarlo.
- Elegir algoritmo (`SHA256withRSA` / `SHA512withRSA`).
- Configurar opciones PDF:
	- firmar en todas las páginas o una concreta,
	- firma visible o no,
	- imagen de firma y aplicación en todas/una página.
- Ejecutar flujo de firma con **detección automática** de operación:
	- `sign` para documentos/PDF no procesados,
	- `cosign` para artefactos internos previos del flujo.

### Salida por defecto de ficheros

- Si `output_dir` está vacío y la entrada es una ruta de archivo/directorio real, los resultados se guardan en el **mismo directorio del fichero de entrada**.
- Si se usa el flujo en memoria (por ejemplo, `Choose file` sin ruta absoluta disponible), la salida por defecto es `.` salvo que se indique `output_dir`.

### Nota sobre `Choose file` en Tauri

En algunos entornos, el selector HTML de fichero no entrega una ruta absoluta del sistema y solo proporciona el nombre (`ejemplo.pdf`).

Para ese caso, la UI aplica fallback automático:

- usa el fichero seleccionado en memoria (base64),
- llama al comando `process_signing_workflow_memory`,
- y genera salida en el `output_dir` indicado (o en `.` si no se indica).

### Comando principal del frontend

La UI invoca el comando Tauri:

- `process_signing_workflow(req)`

Para selecciones de fichero sin ruta absoluta, la UI usa:

- `process_signing_workflow_memory(req)`

Entrada:

- `input_path`: ruta de archivo o directorio
- `output_dir`: opcional
- `algorithm`
- `pkcs12 { path, password }`
- `pdf_options { sign_all_pages, sign_page, visible_signature, image_path, image_all_pages, image_page }`

Salida:

- resumen (`total`, `success_count`, `failure_count`)
- detalle por archivo (`detected_format`, `detected_operation`, `output_path`, `detail`)

## Integración desde navegador por WebSocket local (Fase 3)

El backend expone comandos Tauri para gestionar el bridge local:

- `start_browser_bridge(bind_addr?)`
	- Arranca el servidor WebSocket local en loopback IPv4.
	- `bind_addr` es opcional. Por defecto: `127.0.0.1:43123`.
	- Por seguridad, solo se acepta `127.0.0.1`.
- `stop_browser_bridge()`
	- Solicita parada del listener y detiene la aceptación de nuevas conexiones.
- `get_browser_bridge_status()`
	- Devuelve estado (`running`, `bind_addr`, `detail`).

### Protocolo JSON (mensaje de entrada)

Formato simplificado tipo AutoFirma:

```json
{
	"operation": "sign|cosign|sign_pdf|cosign_pdf|inspect_pkcs12",
	"...payload": "..."
}
```

También se soporta variante con `payload` explícito:

```json
{
	"operation": "sign",
	"payload": {
		"input_b64": "...",
		"algorithm": "SHA256withRSA",
		"pkcs12": {
			"path": "/ruta/cert.p12",
			"password": "1234"
		}
	}
}
```

### Operaciones soportadas y payload esperado

- `sign` / `sign_pdf`
	- `input_b64`, `algorithm`, `pkcs12 { path, password }`
- `cosign` / `cosign_pdf`
	- `existing_signature_b64`, `algorithm`, `pkcs12 { path, password }`
- `inspect_pkcs12`
	- `path`, `password`

### Respuestas del bridge

Éxito:

```json
{
	"ok": true,
	"result": { "...": "..." }
}
```

Error:

```json
{
	"ok": false,
	"error": {
		"code": "VALIDATION_ERROR|KEYSTORE_ERROR|CRYPTO_ERROR|PROTOCOL_ERROR|INTERNAL_ERROR",
		"message": "..."
	}
}
```

### Ejemplo mínimo desde navegador

```js
const ws = new WebSocket('ws://127.0.0.1:43123');

ws.onopen = () => {
	ws.send(JSON.stringify({
		operation: 'inspect_pkcs12',
		path: '/tmp/cert.p12',
		password: '1234'
	}));
};

ws.onmessage = (event) => {
	const response = JSON.parse(event.data);
	console.log(response);
};
```

### Limitación actual de parada

`stop_browser_bridge()` detiene el listener principal y la aceptación de nuevas conexiones. Si un cliente ya tiene un WebSocket abierto, su cierre depende del ciclo de vida de ese cliente; puede permanecer activo un breve tiempo.

## Firma/cofirma PDF nativa en Rust

La firma PDF del backend se ejecuta de forma nativa en Rust, sin puente Java ni dependencia de `clienteafirma` en runtime.

- Operación de firma PDF: genera `*.signed.pdf`.
- Operación de cofirma PDF (sobre PDF ya firmado): genera `*.cosigned.pdf`.

Notas de esta fase:

- Se usa firma criptográfica RSA real con el certificado PKCS#12.
- La metadata de firma/cofirma se conserva en un contenedor interno embebido en el PDF.
- El resultado es apto para el flujo interno del proyecto, pero todavía no equivale a una implementación PAdES interoperable completa.
