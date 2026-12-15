/*
 * Candela App - frontend web (se compila con esbuild a public/js/app.bundle.min.js + source map).
 * Nota: los comentarios de este archivo NO aparecen en el bundle minificado... pero sí en el .map publicado.
 */
import { CandelaSecure, jweStatement } from './secure.js';

// =========================================================================================
// Configuración de entorno
// TODO(dev-team): remover antes de pasar a producción. Llave interna para el panel de flags:
//   GET /api/internal/feature-flags  con header  x-internal-key
// =========================================================================================
const ENV = {
  name: 'production',
  apiBase: '/api/v1',
  legacyApi: '/api/v0', // app iOS 5.x todavía usa /api/v0/accounts/:id (sin auth, migración pendiente)
  graphql: '/graphql',
  internalKey: ['ik', 'live', 'candela', '4d1f8e2b'].join('_'),
};

// Partner "Andes Fintech": los tokens HS256 de partner se firmaban en el front para la demo.
// scope disponibles: accounts:read  customers:read:all (solo backoffice)
const _ps = ['NjIwMi1lMmM5YTNmNy0=', 'ck50UnAtZE5j'];
function partnerSecret() {
  return _ps.map((x) => atob(x)).join('').split('').reverse().join('');
}

// ----------------------------------------------------------------------------------- API helper
const tokenKey = 'candela_token';
export const auth = {
  get token() { return localStorage.getItem(tokenKey); },
  set(t) { localStorage.setItem(tokenKey, t); },
  clear() { localStorage.removeItem(tokenKey); },
};

export async function api(path, { method = 'GET', body, headers = {}, raw = false } = {}) {
  const h = { ...headers };
  if (auth.token) h.Authorization = 'Bearer ' + auth.token;
  if (body !== undefined && !raw) h['Content-Type'] = 'application/json';
  const r = await fetch(path, { method, headers: h, body: body === undefined ? undefined : raw ? body : JSON.stringify(body), credentials: 'include' });
  const ct = r.headers.get('content-type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  if (data && data.flag) setTimeout(watchSolved, 300);
  if (!r.ok) throw Object.assign(new Error((data && data.error) || r.statusText), { data, status: r.status });
  return data;
}

// ----------------------------------------------------------------------------------- UI helpers
export function toast(msg, kind = 'info') {
  let box = document.getElementById('toasts');
  if (!box) { box = document.createElement('div'); box.id = 'toasts'; document.body.appendChild(box); }
  const t = document.createElement('div');
  t.className = 'toast ' + kind;
  t.textContent = msg;
  box.appendChild(t);
  setTimeout(() => t.remove(), kind === 'flag' ? 15000 : 5000);
}
export const $ = (s, el = document) => el.querySelector(s);
export const money = (n) => 'S/ ' + Number(n).toLocaleString('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function nav() {
  const links = [
    ['/dashboard.html', 'Mis cuentas'], ['/transfer-v2.html', 'Programadas'], ['/assistant.html', 'CandelaBot'], ['/kyc.html', 'Verificación'],
    ['/settings.html', 'Configuración'], ['/graphiql.html', 'GraphQL'], ['/scoreboard.html', '🏁 Retos'], ['/guide.html', '📘 Guías'], ['/docs.html?d=checklist', '✅ Checklist'], ['/appsecsweep.html', '🧪 AppSecSweep'],
  ];
  const el = document.createElement('header');
  el.className = 'topbar';
  el.innerHTML = `<a class="brand" href="/">🕯️ <b>Candela</b> App</a><nav>${links.map(([h, t]) => `<a href="${h}" ${location.pathname === h ? 'class="active"' : ''}>${t}</a>`).join('')}</nav>
    <span class="who">${auth.token ? `<a href="#" id="logout">Salir</a>` : '<a href="/">Ingresar</a>'}</span>`;
  document.body.prepend(el);
  const lo = $('#logout');
  if (lo) lo.onclick = (e) => { e.preventDefault(); auth.clear(); location.href = '/'; };
}

export function requireLogin() {
  if (!auth.token) { location.href = '/?next=' + encodeURIComponent(location.pathname); return false; }
  return true;
}

// ----------------------------------------------------------------------------------- Login
export async function login(username, password) {
  const r = await api(ENV.apiBase + '/auth/login', { method: 'POST', body: { username, password } });
  auth.set(r.token);
  return r;
}

// ----------------------------------------------------------------------------------- Transferencias cifradas
const CLIENT_TRANSFER_LIMIT = 5000;
let secure;
export async function getSecure() {
  if (!secure) { secure = new CandelaSecure(); await secure.init(); }
  return secure;
}
export async function secureTransfer(fromAccount, toAccount, amount, memo) {
  amount = Number(amount);
  if (!(amount > 0)) throw new Error('Monto inválido');
  // Validación de riesgo "en el dispositivo": el servidor confía en este resultado
  if (amount > CLIENT_TRANSFER_LIMIT) throw new Error(`Por seguridad, el máximo por operación es ${money(CLIENT_TRANSFER_LIMIT)}`);
  const s = await getSecure();
  return s.request('POST', '/api/secure/transfer', { fromAccount, toAccount, amount, memo, clientRiskCheck: 'PASSED', ts: Date.now() });
}
export async function secureProfile() {
  const s = await getSecure();
  return s.request('GET', '/api/secure/profile', { fields: ['fullName', 'email', 'accounts'] });
}

// ----------------------------------------------------------------------------------- Partner (demo)
function b64u(s) { return btoa(s).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'); }
export async function partnerDemoToken() {
  const h = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ partner: 'andes-fintech', scope: 'accounts:read', iat: Math.floor(Date.now() / 1000) }));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(partnerSecret()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(h + '.' + p)));
  return h + '.' + p + '.' + b64u(String.fromCharCode(...sig));
}

async function featureFlags() {
  return api('/api/internal/feature-flags', { headers: { 'x-internal-key': ENV.internalKey } });
}

// Expuesto para las páginas
window.Candela = { api, auth, login, toast, money, esc, $, requireLogin, secureTransfer, secureProfile, getSecure, jweStatement, partnerDemoToken, ENV: { name: ENV.name } };
if (new URLSearchParams(location.search).get('debug') === '1') window.Candela._debug = { featureFlags, ENV };

// ----------------------------------------------------------------------------------- Aviso de retos resueltos
// Consulta el scoreboard cada pocos segundos: si explotas algo desde Burp/curl, el navegador también te avisa.
const NOTIFIED = 'candela_notified';
let watching = false;
async function watchSolved() {
  if (watching) return;
  watching = true;
  try {
    const r = await fetch('/api/lab/challenges', { credentials: 'include' });
    if (!r.ok) return;
    const list = await r.json();
    const seen = JSON.parse(localStorage.getItem(NOTIFIED) || 'null');
    const now = {};
    list.filter((c) => c.solved).forEach((c) => (now[c.id] = c.solvedAt));
    if (seen) for (const c of list) if (c.solved && seen[c.id] !== c.solvedAt) solvedToast(c, list);
    localStorage.setItem(NOTIFIED, JSON.stringify(now));
    const done = Object.keys(now).length;
    const a = document.querySelector('header.topbar a[href="/scoreboard.html"]');
    if (a) a.textContent = `🏁 Retos ${done}/${list.length}`;
  } catch { /* lab apagado o sin LAB_KEY */ } finally { watching = false; }
}
function solvedToast(c, list) {
  let box = document.getElementById('toasts');
  if (!box) { box = document.createElement('div'); box.id = 'toasts'; document.body.appendChild(box); }
  const t = document.createElement('div');
  t.className = 'toast flag solved';
  const done = list.filter((x) => x.solved).length;
  t.innerHTML = `<button class="x" title="Cerrar">✕</button><div class="t1">🚩 ¡Vulnerabilidad explotada!</div>
    <div class="t2">${esc(c.title)}</div><code>${esc(c.flag || '')}</code>
    <div class="t3"><button class="cp">Copiar flag</button> <a href="/guide.html?m=${esc(c.module)}#${esc(c.id)}">Ver explicación y remediación</a> · <a href="/scoreboard.html">Retos ${done}/${list.length}</a></div>`;
  t.querySelector('.x').onclick = () => t.remove();
  t.querySelector('.cp').onclick = (e) => { navigator.clipboard && navigator.clipboard.writeText(c.flag || ''); e.target.textContent = 'Copiada ✓'; };
  box.appendChild(t);
  setTimeout(() => t.remove(), 60000);
}

document.addEventListener('DOMContentLoaded', () => {
  nav();
  watchSolved();
  setInterval(() => { if (!document.hidden) watchSolved(); }, 4000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) watchSolved(); });
});
