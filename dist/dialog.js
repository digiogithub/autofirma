const { invoke } = window.__TAURI__.core;
const id = Number(new URLSearchParams(location.search).get('id'));
const content = document.getElementById('content');
let answer = () => null;

function respond(value) {
  invoke('dialog_respond', { id, value });
}

document.getElementById('cancel').onclick = () => respond(null);
document.getElementById('ok').onclick = () => respond(answer());

invoke('dialog_request', { id }).then((req) => {
  if (!req) return;
  if (req.kind === 'certificates') {
    content.innerHTML = '<h2>Seleccione un certificado</h2>';
    const table = document.createElement('table');
    table.innerHTML = '<thead><tr><th>Titular</th><th>Emisor</th><th>Caduca</th></tr></thead>';
    const body = document.createElement('tbody');
    let selected = 0;
    req.certificates.forEach((c, i) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td></td><td></td><td></td>`;
      tr.children[0].textContent = c.subject;
      tr.children[1].textContent = c.issuer;
      tr.children[2].textContent = c.notAfter + (c.expired ? ' (caducado)' : '');
      if (i === 0) tr.className = 'selected';
      tr.onclick = () => {
        body.querySelectorAll('tr').forEach((r) => (r.className = ''));
        tr.className = 'selected';
        selected = i;
      };
      tr.ondblclick = () => respond(i);
      body.appendChild(tr);
    });
    table.appendChild(body);
    content.appendChild(table);
    answer = () => selected;
  } else if (req.kind === 'password') {
    content.innerHTML = '<h2></h2><input id="pw" type="password" autofocus>';
    content.querySelector('h2').textContent = req.message || 'Contraseña';
    const pw = document.getElementById('pw');
    pw.onkeydown = (e) => { if (e.key === 'Enter') respond(pw.value); };
    answer = () => pw.value;
  }
});
