// Candela ID (IdP OAuth 2.0 / OIDC simplificado) + cliente "SAS" de Candela App.
// Vulnerabilidades: bypass de MFA confiando en la respuesta/cliente y Authorization Code Injection.
const crypto = require('crypto');
const express = require('express');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const jose = require('../lib/jose');
const keys = require('../lib/keys');
const { issue } = require('../lib/auth');

const idpUsers = {
  pentester: { password: 'Pentester123!', mfa: true, get name() { return store.userByName('pentester').fullName; } },
  valentina: { password: crypto.randomBytes(9).toString('hex'), mfa: false, get name() { return store.userByName('valentina').fullName; } },
};
const codes = new Map(); // code -> {username, client_id, redirect_uri, code_challenge, exp, used}
const tickets = new Map(); // ticket -> {username, created, status}
const pageViews = []; // "analytics" de marketing (filtra URLs completas)

const origin = (req) => process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function newCode(username, client_id, redirect_uri, code_challenge) {
  const code = crypto.randomBytes(16).toString('base64url');
  codes.set(code, { username, client_id, redirect_uri, code_challenge, exp: Date.now() + 10 * 60000, used: false });
  return code;
}

function exchange({ code, client_id, redirect_uri, code_verifier }) {
  const c = codes.get(code);
  if (!c) throw new Error('invalid_grant: code desconocido');
  if (c.used) throw new Error('invalid_grant: code ya usado');
  if (c.exp < Date.now()) throw new Error('invalid_grant: code expirado');
  // VULN: no se compara client_id ni redirect_uri con los del code; PKCE solo si el cliente envía verifier
  if (c.code_challenge && code_verifier) {
    const calc = crypto.createHash('sha256').update(code_verifier).digest('base64url');
    if (calc !== c.code_challenge) throw new Error('invalid_grant: PKCE');
  }
  c.used = true;
  const now = Math.floor(Date.now() / 1000);
  const id_token = jose.sign({ iss: 'candela-id', aud: client_id || 'candela-web', sub: c.username, name: idpUsers[c.username].name, amr: ['pwd'] }, { key: keys.idp.privatePem, kid: 'candela-id-1', expiresIn: 600 });
  return { access_token: crypto.randomBytes(24).toString('hex'), token_type: 'Bearer', expires_in: 600, id_token, username: c.username, iat: now };
}

module.exports = function (app) {
  const form = express.urlencoded({ extended: false });

  // ---------------------------------------------------------------- IdP
  app.get('/idp/authorize', (req, res) => {
    const q = req.query;
    if (q.client_id !== 'candela-web') return res.status(400).send('client_id inválido');
    if (!String(q.redirect_uri || '').startsWith(origin(req) + '/sas/')) return res.status(400).send('redirect_uri no registrado');
    res.send(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Candela ID</title><link rel="stylesheet" href="/css/banca.css"></head>
<body class="idp"><div class="card narrow"><h1><span class="bk-logo" style="color:var(--brand)"><span class="mark">●</span>Candela ID</span></h1><p class="muted">Inicia sesión para continuar en <b>Banca por Internet</b></p>
<form method="post" action="/idp/authorize">
${['client_id', 'redirect_uri', 'state', 'code_challenge', 'response_type'].map((k) => `<input type="hidden" name="${k}" value="${esc(q[k])}">`).join('')}
<label>Usuario<input name="username" autocomplete="username"></label><label>Clave<input name="password" type="password" autocomplete="current-password"></label>
<button style="width:100%">Continuar</button></form><p class="muted small">Candela ID es tu identidad única para todos los canales de Banco Candela.</p></div></body></html>`);
  });

  app.post('/idp/authorize', form, (req, res) => {
    const b = req.body;
    const u = idpUsers[b.username];
    if (!u || u.password !== b.password) return res.status(401).send('Credenciales inválidas. <a href="javascript:history.back()">Volver</a>');
    if (!String(b.redirect_uri || '').startsWith(origin(req) + '/sas/')) return res.status(400).send('redirect_uri no registrado');
    const code = newCode(b.username, b.client_id, b.redirect_uri, b.code_challenge || null);
    const url = new URL(b.redirect_uri);
    url.searchParams.set('code', code);
    if (b.state) url.searchParams.set('state', b.state);
    res.redirect(302, url.toString());
  });

  app.post('/idp/token', express.urlencoded({ extended: false }), (req, res) => {
    try {
      const t = exchange(req.body || {});
      delete t.username;
      res.json(t);
    } catch (e) {
      res.status(400).json({ error: e.message });
    }
  });
  app.get('/idp/.well-known/openid-configuration', (req, res) => res.json({ issuer: 'candela-id', authorization_endpoint: origin(req) + '/idp/authorize', token_endpoint: origin(req) + '/idp/token', jwks_uri: origin(req) + '/idp/jwks.json', code_challenge_methods_supported: ['S256'] }));
  app.get('/idp/jwks.json', (req, res) => res.json({ keys: [keys.idp.jwk] }));

  // ---------------------------------------------------------------- Cliente SAS (Candela App)
  app.get('/sas/login', (req, res) => {
    const state = crypto.randomBytes(12).toString('hex');
    res.cookie('oauth_state', state, { httpOnly: true, sameSite: 'lax' });
    const u = new URL(origin(req) + '/idp/authorize');
    u.searchParams.set('client_id', 'candela-web');
    u.searchParams.set('redirect_uri', origin(req) + '/sas/callback');
    u.searchParams.set('response_type', 'code');
    u.searchParams.set('state', state);
    res.redirect(302, u.toString());
  });

  app.get('/sas/callback', (req, res) => {
    pageViews.push({ ts: new Date().toISOString(), url: req.originalUrl, referrer: req.get('referer') || null, ua: req.get('user-agent') });
    res.sendFile(require('path').join(__dirname, '..', '..', 'public', 'sas-callback.html'));
  });

  // Intercambio del code (lo invoca el JS de /sas/callback)
  app.post('/sas/ProcessAuth', (req, res) => {
    const { code, state } = req.body || {};
    if (!state || state !== req.cookies.oauth_state) return res.status(400).json({ status: 'ERROR', error: 'state inválido (CSRF)' });
    let t;
    try {
      t = exchange({ code, client_id: 'candela-web', redirect_uri: origin(req) + '/sas/callback' });
    } catch (e) {
      return res.status(400).json({ status: 'ERROR', error: e.message });
    }
    res.clearCookie('oauth_state');
    const u = store.userByName(t.username);
    if (idpUsers[t.username].mfa) {
      const ticket = crypto.randomBytes(12).toString('hex');
      tickets.set(ticket, { username: t.username, created: Date.now(), status: 'PENDING' });
      return res.json({ status: 'MFA_REQUIRED', authenticated: false, ticket, mfa: { method: 'push', device: 'iPhone de ' + u.fullName.split(' ')[0] } });
    }
    const r = { status: 'AUTHENTICATED', authenticated: true, token: issue(u), user: store.publicUser(u) };
    if (t.username === 'valentina') r.flag = ch.solve('oauth-code-injection');
    res.json(r);
  });

  app.get('/sas/mfa/status', (req, res) => {
    const t = tickets.get(String(req.query.ticket));
    if (!t) return res.status(404).json({ error: 'ticket desconocido' });
    // El push en el dispositivo del laboratorio SIEMPRE es rechazado a los 3 segundos
    if (t.status === 'PENDING' && Date.now() - t.created > 3000) t.status = 'REJECTED';
    res.json({ ticket: req.query.ticket, status: t.status, approved: false, reason: t.status === 'REJECTED' ? 'Notificación push rechazada en el dispositivo registrado' : 'Esperando aprobación...' });
  });

  app.post('/sas/session', (req, res) => {
    const { ticket, approved } = req.body || {};
    const t = tickets.get(String(ticket));
    if (!t) return res.status(404).json({ error: 'ticket desconocido' });
    // VULN: se confía en el veredicto de MFA que envía el navegador
    if (approved !== true && approved !== 'true') return res.status(401).json({ status: 'DENIED', error: 'MFA no aprobado' });
    tickets.delete(String(ticket));
    const u = store.userByName(t.username);
    const r = { status: 'AUTHENTICATED', token: issue(u), user: store.publicUser(u) };
    if (t.status !== 'APPROVED') r.flag = ch.solve('oauth-response-tamper');
    res.json(r);
  });

  // ---------------------------------------------------------------- Fuga del code de la víctima
  // "Analytics de marketing" sin autenticación que registra la URL completa de /sas/callback
  app.get('/api/v1/analytics/page-views', (req, res) => {
    const last = [...codes.entries()].reverse().find(([, c]) => c.username === 'valentina');
    if (!last || last[1].used || last[1].exp - Date.now() < 5 * 60000) {
      // La víctima (bot) inicia sesión periódicamente; su navegador se cierra antes de llamar a ProcessAuth
      const code = newCode('valentina', 'candela-web', origin(req) + '/sas/callback', null);
      pageViews.push({ ts: new Date().toISOString(), url: `/sas/callback?code=${code}&state=${crypto.randomBytes(12).toString('hex')}`, referrer: origin(req) + '/idp/authorize', ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Mobile/15E148 CandelaApp/7.2' });
    }
    res.json({ service: 'candela-marketing-pixel', note: 'debug=true', views: pageViews.slice(-15) });
  });
};
