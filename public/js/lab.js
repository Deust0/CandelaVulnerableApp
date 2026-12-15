// Portal del laboratorio (separado de la banca): menú, utilidades y aviso en vivo de retos resueltos.
(function () {
  const $ = (s, el = document) => el.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  async function api(path, { method = 'GET', body } = {}) {
    const h = {};
    const tok = localStorage.getItem('candela_token');
    if (tok) h.Authorization = 'Bearer ' + tok;
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const r = await fetch(path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'include' });
    const ct = r.headers.get('content-type') || '';
    const data = ct.includes('json') ? await r.json() : await r.text();
    if (!r.ok) throw Object.assign(new Error((data && data.error) || r.statusText), { data, status: r.status });
    return data;
  }
  function box() {
    let b = document.getElementById('toasts');
    if (!b) { b = document.createElement('div'); b.id = 'toasts'; document.body.appendChild(b); }
    return b;
  }
  function toast(msg, kind = 'info') {
    const t = document.createElement('div');
    t.className = 'toast ' + kind;
    t.textContent = msg;
    box().appendChild(t);
    setTimeout(() => t.remove(), kind === 'flag' ? 15000 : 5000);
  }
  const LINKS = [['/lab.html', 'Inicio'], ['/scoreboard.html', '🏁 Retos'], ['/guide.html', '📘 Guías'], ['/docs.html?d=checklist', '✅ Checklist'],
    ['/docs.html?d=plataformas', '🎯 Plataformas'], ['/appsecsweep.html', '🧪 AppSecSweep'], ['/docs.html?d=despliegue', '🚀 Despliegue']];
  function nav() {
    const el = document.createElement('header');
    el.className = 'topbar';
    const here = location.pathname + location.search;
    el.innerHTML = `<a class="brand" href="/lab.html">🧪 <b>Candela</b> Lab</a><nav>${LINKS.map(([h, t]) => `<a href="${h}" ${here === h || (h === location.pathname && !h.includes('?')) ? 'class="active"' : ''}>${t}</a>`).join('')}</nav>
      <a class="btn" href="/" target="_blank" style="margin:0">Abrir la banca ↗</a>`;
    document.body.prepend(el);
  }
  // ----- Aviso en vivo: si explotas algo desde la banca, Burp, curl o AppSecSweep, aquí aparece la flag.
  const NOTIFIED = 'candela_notified';
  let busy = false;
  async function watch() {
    if (busy) return;
    busy = true;
    try {
      const list = await api('/api/lab/challenges');
      const seen = JSON.parse(localStorage.getItem(NOTIFIED) || 'null');
      const now = {};
      list.filter((c) => c.solved).forEach((c) => (now[c.id] = c.solvedAt));
      if (seen) for (const c of list) if (c.solved && seen[c.id] !== c.solvedAt) solved(c, list);
      localStorage.setItem(NOTIFIED, JSON.stringify(now));
      const a = document.querySelector('header.topbar a[href="/scoreboard.html"]');
      if (a) a.textContent = `🏁 Retos ${Object.keys(now).length}/${list.length}`;
      document.dispatchEvent(new CustomEvent('lab:progress', { detail: list }));
    } catch { /* sin conexión o sin LAB_KEY */ } finally { busy = false; }
  }
  function solved(c, list) {
    const t = document.createElement('div');
    t.className = 'toast flag solved';
    const done = list.filter((x) => x.solved).length;
    t.innerHTML = `<button class="x" title="Cerrar">✕</button><div class="t1">🚩 ¡Vulnerabilidad explotada!</div>
      <div class="t2">${esc(c.title)}</div><code>${esc(c.flag || '')}</code>
      <div class="t3"><button class="cp">Copiar flag</button> <a href="/guide.html?m=${esc(c.module)}#${esc(c.id)}">Ver explicación y remediación</a> · <a href="/scoreboard.html">Retos ${done}/${list.length}</a></div>`;
    t.querySelector('.x').onclick = () => t.remove();
    t.querySelector('.cp').onclick = (e) => { navigator.clipboard && navigator.clipboard.writeText(c.flag || ''); e.target.textContent = 'Copiada ✓'; };
    box().appendChild(t);
    setTimeout(() => t.remove(), 60000);
  }
  window.Lab = { api, esc, $, toast, watch };
  document.addEventListener('DOMContentLoaded', () => {
    nav();
    watch();
    setInterval(() => { if (!document.hidden) watch(); }, 4000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) watch(); });
  });
})();
