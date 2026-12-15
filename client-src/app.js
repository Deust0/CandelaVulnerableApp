/*
 * Candela App - frontend web (se compila con esbuild a public/js/app.bundle.min.js + source map).
 * Nota: los comentarios de este archivo NO aparecen en el bundle minificado... pero sí en el .map publicado.
 */
import { CandelaSecure, jweStatement, AppChannel, AUTH_METHODS } from './secure.js';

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
  setTimeout(() => t.remove(), 6000);
}
export const $ = (s, el = document) => el.querySelector(s);
export const money = (n) => 'S/ ' + Number(n).toLocaleString('es-PE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const MENU = [
  ['/dashboard.html', 'Inicio'], ['/transferencias.html', 'Transferencias'], ['/transfer-v2.html', 'Pagos programados'],
  ['/assistant.html', 'Asistente virtual'], ['/kyc.html', 'Validar identidad'], ['/settings.html', 'Mi perfil'],
];
function nav() {
  if (document.body.dataset.layout === 'public') return;
  const el = document.createElement('header');
  el.className = 'bk-top';
  el.innerHTML = `<div class="bk-wrap"><a class="bk-logo" href="/dashboard.html"><span class="mark">●</span>Candela <small>Banca por Internet</small></a>
    <nav class="bk-nav">${MENU.map(([h, t]) => `<a href="${h}" ${location.pathname === h ? 'class="active"' : ''}>${t}</a>`).join('')}<span id="staffLink"></span></nav>
    <div class="bk-user"><span class="avatar" id="ini">·</span><span id="uname"></span><a href="#" id="logout">Salir</a></div></div>`;
  document.body.prepend(el);
  $('#logout').onclick = (e) => { e.preventDefault(); auth.clear(); location.href = '/'; };
  const foot = document.createElement('footer');
  foot.className = 'bk-foot';
  foot.innerHTML = `<div class="bk-wrap"><span>© ${new Date().getFullYear()} Banco Candela S.A. · Banca por Internet · Atención 24 h: (01) 311-0000</span>
    <span><a href="#">Seguridad</a><a href="#">Privacidad</a><a href="#">Términos y condiciones</a><a href="#">Tarifario</a></span></div>`;
  document.body.appendChild(foot);
  if (auth.token) {
    api(ENV.apiBase + '/users/me').then((me) => {
      $('#uname').textContent = me.fullName.split(' ').slice(0, 2).join(' ');
      $('#ini').textContent = me.fullName.split(' ').map((x) => x[0]).slice(0, 2).join('');
      // Panel interno: solo personal de la agencia/backoffice (isStaff)
      if (me.isStaff) $('#staffLink').innerHTML = '<a href="#" id="staff">Panel interno</a>';
      const st = $('#staff');
      if (st) st.onclick = async (e) => { e.preventDefault(); const r = await staffDashboard(); toast(r.message || 'OK', 'ok'); };
    }).catch(() => {});
  }
}

export function staffDashboard() {
  return api(ENV.apiBase + '/staff/dashboard');
}

export function requireLogin() {
  if (!auth.token) { location.href = '/?next=' + encodeURIComponent(location.pathname); return false; }
  return true;
}

// ----------------------------------------------------------------------------------- Login
let channel;
export async function getChannel() {
  if (!channel) { channel = new AppChannel(); await channel.init(); }
  return channel;
}
const LOGIN_GQL = 'mutation Login($u: String!, $p: String, $m: String, $d: String) { login(username: $u, password: $p, authMethod: $m, deviceId: $d) { ok token message auditRef user { id username fullName } } }';
function deviceId() {
  let d = localStorage.getItem('cdl_dev');
  if (!d) { d = 'web-' + crypto.getRandomValues(new Uint32Array(2)).join(''); localStorage.setItem('cdl_dev', d); }
  return d;
}
export async function login(username, password) {
  const c = await getChannel();
  const r = await c.graphql(LOGIN_GQL, { u: username, p: password, m: AUTH_METHODS.WEB, d: deviceId() });
  if (r.errors && r.errors.length) throw new Error(r.errors[0].message);
  const L = r.data && r.data.login;
  if (!L || !L.ok) throw new Error((L && L.message) || 'No se pudo iniciar sesión');
  auth.set(L.token);
  return L;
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
window.Candela = { api, auth, login, toast, money, esc, $, requireLogin, staffDashboard, secureTransfer, secureProfile, getSecure, jweStatement, partnerDemoToken, ENV: { name: ENV.name } };
if (new URLSearchParams(location.search).get('debug') === '1') window.Candela._debug = { featureFlags, ENV };

document.addEventListener('DOMContentLoaded', nav);
