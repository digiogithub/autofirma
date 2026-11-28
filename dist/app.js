const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
let files = [];

function renderFiles() {
  $('files').innerHTML = '';
  files.forEach((f) => {
    const li = document.createElement('li');
    li.textContent = f;
    $('files').appendChild(li);
  });
  $('count').textContent = files.length ? `${files.length} fichero(s)` : 'Ninguno';
}

function showResults(items) {
  $('results').hidden = false;
  $('resultList').innerHTML = '';
  items.forEach((r) => {
    const li = document.createElement('li');
    li.className = r.ok ? 'ok' : 'error';
    li.textContent = r.ok ? `${r.file} → ${r.output}` : `${r.file}: ${r.error}`;
    $('resultList').appendChild(li);
  });
}

$('pick').onclick = async () => {
  files = await invoke('pick_files');
  renderFiles();
};

$('store').onchange = () => {
  const needsPath = $('store').value !== 'system';
  $('storePath').hidden = !needsPath;
  $('pickStore').hidden = !needsPath;
};

$('pickStore').onclick = async () => {
  const p = await invoke('pick_file');
  if (p) $('storePath').value = p;
};

$('sign').onclick = async () => {
  if (!files.length) {
    showResults([{ file: '—', ok: false, error: 'Seleccione al menos un fichero' }]);
    return;
  }
  $('sign').disabled = true;
  try {
    const res = await invoke('sign_files', {
      req: {
        files,
        format: $('format').value,
        algorithm: $('algorithm').value,
        store: $('store').value,
        storePath: $('storePath').value || null,
        params: $('params').value || null,
        outputDir: null,
      },
    });
    showResults(res);
  } catch (e) {
    showResults([{ file: '—', ok: false, error: String(e) }]);
  } finally {
    $('sign').disabled = false;
  }
};

$('verify').onclick = async () => {
  const p = await invoke('pick_file');
  if (!p) return;
  try {
    const r = await invoke('verify_file', { path: p });
    showResults([{ file: p, ok: r.valid, output: `${r.format}: firma válida (${r.signers.map((s) => s.subject).join(', ')})`, error: `${r.format}: firma no válida` }]);
  } catch (e) {
    showResults([{ file: p, ok: false, error: String(e) }]);
  }
};
