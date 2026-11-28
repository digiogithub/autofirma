(function () {
    const invoke =
        window.__TAURI__?.core?.invoke ||
        window.__TAURI_INTERNALS__?.invoke ||
        null;

    const byId = (id) => document.getElementById(id);
    const inputPath = byId('inputPath');
    const outputDir = byId('outputDir');
    const pkcs12Path = byId('pkcs12Path');
    const pkcs12Password = byId('pkcs12Password');
    const algorithm = byId('algorithm');
    const signAllPages = byId('signAllPages');
    const signPage = byId('signPage');
    const visibleSignature = byId('visibleSignature');
    const imagePath = byId('imagePath');
    const imageAllPages = byId('imageAllPages');
    const imagePage = byId('imagePage');
    const processBtn = byId('processBtn');
    const inspectBtn = byId('inspectBtn');
    const inspectOut = byId('inspectOut');
    const status = byId('status');
    const summary = byId('summary');
    const tbody = byId('resultsTable').querySelector('tbody');
    const dropZone = byId('dropZone');
    const filePicker = byId('filePicker');
    const dirPicker = byId('dirPicker');
    let pickedBrowserFile = null;

    function setStatus(text, isError) {
        status.textContent = text;
        status.style.color = isError ? '#8f2d2d' : '#5e5a54';
    }

    function getFilePathFromFile(file) {
        if (!file) return '';
        return file.path || file.webkitRelativePath || file.name || '';
    }

    function handlePickedFile(file) {
        pickedBrowserFile = file || null;
        const path = getFilePathFromFile(file);
        if (!path) {
            setStatus('Archivo seleccionado sin ruta absoluta: se usará modo en memoria al firmar.', false);
            return;
        }
        inputPath.value = path;
        setStatus(`Ruta seleccionada: ${path}`, false);
    }

    function isLikelyAbsolutePath(path) {
        if (!path) return false;
        return path.startsWith('/') || /^[a-zA-Z]:\\/.test(path);
    }

    function arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
            const chunk = bytes.subarray(i, i + chunkSize);
            binary += String.fromCharCode.apply(null, chunk);
        }
        return btoa(binary);
    }

    filePicker?.addEventListener('change', (e) => {
        const file = e.target.files?.[0];
        handlePickedFile(file);
    });

    dirPicker?.addEventListener('change', (e) => {
        const file = e.target.files?.[0];
        handlePickedFile(file);
    });

    dropZone?.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('drag');
    });

    dropZone?.addEventListener('dragleave', () => {
        dropZone.classList.remove('drag');
    });

    dropZone?.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('drag');
        const file = e.dataTransfer?.files?.[0];
        handlePickedFile(file);
    });

    function toOptionalNumber(v) {
        const trimmed = (v || '').toString().trim();
        if (!trimmed) return null;
        const n = Number(trimmed);
        if (!Number.isFinite(n) || n < 1) return null;
        return Math.floor(n);
    }

    function clearTable() {
        tbody.innerHTML = '';
    }

    function renderResults(items) {
        clearTable();
        for (const item of items || []) {
            const tr = document.createElement('tr');
            tr.className = item.success ? 'ok' : 'err';
            const cells = [
                item.input_path,
                item.detected_format,
                item.detected_operation,
                item.success ? 'OK' : 'ERROR',
                item.output_path || item.detail,
            ];
            for (const cell of cells) {
                const td = document.createElement('td');
                td.textContent = String(cell || '');
                tr.appendChild(td);
            }
            tbody.appendChild(tr);
        }
    }

    inspectBtn?.addEventListener('click', async () => {
        if (!invoke) {
            setStatus('API Tauri no detectada. Ejecuta esta UI dentro de la app Tauri.', true);
            return;
        }

        inspectOut.textContent = '';
        try {
            setStatus('Verificando certificado...', false);
            const result = await invoke('inspect_pkcs12', {
                req: {
                    path: pkcs12Path.value.trim(),
                    password: pkcs12Password.value,
                },
            });
            inspectOut.textContent = JSON.stringify(result, null, 2);
            setStatus('Certificado OK.', false);
        } catch (err) {
            inspectOut.textContent = JSON.stringify(err, null, 2);
            setStatus('Error verificando certificado.', true);
        }
    });

    processBtn?.addEventListener('click', async () => {
        if (!invoke) {
            setStatus('API Tauri no detectada. Ejecuta esta UI dentro de la app Tauri.', true);
            return;
        }

        const payload = {
            input_path: inputPath.value.trim(),
            output_dir: outputDir.value.trim() || null,
            algorithm: algorithm.value,
            pkcs12: {
                path: pkcs12Path.value.trim(),
                password: pkcs12Password.value,
            },
            pdf_options: {
                sign_all_pages: !!signAllPages.checked,
                sign_page: toOptionalNumber(signPage.value),
                visible_signature: !!visibleSignature.checked,
                image_path: imagePath.value.trim() || null,
                image_all_pages: !!imageAllPages.checked,
                image_page: toOptionalNumber(imagePage.value),
            },
        };

        summary.textContent = '';
        clearTable();

        try {
            setStatus('Procesando firma/cofirma...', false);
            let result;

            const canUsePathWorkflow = isLikelyAbsolutePath(payload.input_path);
            if (canUsePathWorkflow) {
                result = await invoke('process_signing_workflow', { req: payload });
            } else if (pickedBrowserFile) {
                setStatus('Ruta no absoluta detectada: usando flujo en memoria para fichero seleccionado...', false);
                const inputBuffer = await pickedBrowserFile.arrayBuffer();
                const memoryPayload = {
                    input_name: pickedBrowserFile.name || payload.input_path || 'archivo',
                    input_b64: arrayBufferToBase64(inputBuffer),
                    output_dir: payload.output_dir,
                    algorithm: payload.algorithm,
                    pkcs12: payload.pkcs12,
                    pdf_options: payload.pdf_options,
                };
                result = await invoke('process_signing_workflow_memory', { req: memoryPayload });
            } else {
                throw {
                    code: 'VALIDATION_ERROR',
                    message:
                        'No hay ruta absoluta válida. Selecciona el archivo con una ruta del sistema o arrástralo de nuevo.',
                };
            }

            summary.textContent = JSON.stringify(
                {
                    total: result.total,
                    success_count: result.success_count,
                    failure_count: result.failure_count,
                },
                null,
                2
            );
            renderResults(result.items);
            setStatus('Proceso finalizado.', false);
        } catch (err) {
            summary.textContent = JSON.stringify(err, null, 2);
            setStatus('Error en proceso de firma/cofirma.', true);
        }
    });

    setStatus('Interfaz lista.', false);
})();
