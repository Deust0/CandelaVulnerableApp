// Candela App - laboratorio bancario deliberadamente vulnerable.
// ⚠️ NO exponer a Internet sin control de acceso: contiene RCE real (SSTI, deserialización).
const path = require('path');
const fs = require('fs');
const express = require('express');
const cookieParser = require('cookie-parser');
const { marked } = require('marked');
const store = require('./lib/db');
const ch = require('./lib/challenges');
const { authenticate } = require('./lib/auth');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = path.join(__dirname, '..');

app.set('trust proxy', false);

// ------------------------------------------------------------------ Compatibilidad con Firebase Hosting
// Firebase Hosting solo reenvía a Cloud Run la cookie "__session". Con FIREBASE_COOKIES=1 todas las cookies
// de la app (oauth_state, candela_prefs, candela_lab...) viajan dentro de __session = base64url(JSON).
if (process.env.FIREBASE_COOKIES) {
  app.use((req, res, next) => {
    const m = /(?:^|;\s*)__session=([^;]+)/.exec(req.headers.cookie || '');
    let jar = {};
    try { if (m) jar = JSON.parse(Buffer.from(decodeURIComponent(m[1]), 'base64url').toString()); } catch { jar = {}; }
    const extra = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
    if (extra) req.headers.cookie = (req.headers.cookie ? req.headers.cookie + '; ' : '') + extra;
    const orig = res.cookie.bind(res);
    const write = () => orig('__session', Buffer.from(JSON.stringify(jar)).toString('base64url'), { httpOnly: true, sameSite: 'lax', secure: req.secure || req.headers['x-forwarded-proto'] === 'https', path: '/' });
    res.cookie = (name, value) => { jar[name] = encodeURIComponent(String(value)); write(); return res; };
    res.clearCookie = (name) => { delete jar[name]; write(); return res; };
    next();
  });
}

// ------------------------------------------------------------------ Lab gate (OBLIGATORIO si se despliega en la nube)
// Con LAB_KEY definido, todo el sitio exige la cookie/header de laboratorio. Las peticiones loopback
// (SSRF, jku, directorio interno) quedan exentas para que los retos sigan funcionando.
if (process.env.LAB_KEY) {
  const crypto = require('crypto');
  const gate = crypto.createHmac('sha256', process.env.LAB_KEY).update('candela-gate').digest('hex');
  const loop = (r) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(r.socket.remoteAddress);
  app.get('/lab-login', (req, res) => {
    if (req.query.key !== process.env.LAB_KEY) return res.status(401).type('html').send('<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Acceso restringido</title><body style="font-family:system-ui;display:grid;place-items:center;height:90vh;background:#f4f6fa"><form style="background:#fff;padding:28px;border-radius:12px;box-shadow:0 4px 20px #0001"><h3 style="margin-top:0">Acceso restringido</h3><input name="key" type="password" placeholder="Clave de acceso" style="padding:9px;width:220px"> <button style="padding:9px 14px">Entrar</button></form></body>');
    res.cookie('candela_lab', gate, { httpOnly: true, sameSite: 'lax', secure: req.secure || req.headers['x-forwarded-proto'] === 'https', maxAge: 7 * 864e5 });
    res.redirect('/');
  });
  app.use((req, res, next) => {
    const c = /(?:^|;\s*)candela_lab=([a-f0-9]+)/.exec(req.headers.cookie || '');
    if (loop(req) || (c && c[1] === gate) || req.headers['x-lab-key'] === process.env.LAB_KEY) return next();
    if (req.method === 'GET' && (req.headers.accept || '').includes('text/html')) return res.redirect('/lab-login');
    res.status(401).json({ error: 'Laboratorio protegido: visita /lab-login o envía el header x-lab-key' });
  });
}

app.use((req, res, next) => {
  res.set('X-Powered-By', 'Express 4 / Candela-Core 7.2.1');
  // VULN (API8): CORS refleja cualquier Origin con credenciales
  if (req.headers.origin) {
    res.set('Access-Control-Allow-Origin', req.headers.origin);
    res.set('Access-Control-Allow-Credentials', 'true');
    res.set('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-key, x-iv, x-client-pubkey, x-candela-signature, x-candela-ts, x-internal-key');
    res.set('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json({ limit: '5mb', verify: (req, res, buf) => { req.rawBody = buf.toString('utf8'); } }));
app.use(cookieParser());
app.use(authenticate);

// ------------------------------------------------------------------ Laboratorio (scoreboard, guías, reset)
const DOCS = path.join(ROOT, 'docs');
app.get('/api/lab/challenges', (req, res) => {
  res.json(ch.status().map(({ id, module, difficulty, title, goal, hints, solved, solvedAt }) => ({ id, module, difficulty, title, goal, hints, solved, solvedAt, flag: solved ? ch.flagFor(id) : undefined })));
});
app.post('/api/lab/submit', (req, res) => {
  const c = ch.submit((req.body || {}).flag || '');
  if (!c) return res.status(400).json({ ok: false, error: 'Flag incorrecta' });
  res.json({ ok: true, challenge: c.id, title: c.title });
});
app.get('/lab', (req, res) => res.redirect('/lab.html'));
app.post('/api/lab/reset', (req, res) => {
  store.reset();
  for (const k of Object.keys(Object.prototype)) delete Object.prototype[k]; // limpia prototype pollution
  if ((req.body || {}).scores) ch.reset();
  res.json({ ok: true, message: 'Datos reiniciados' + ((req.body || {}).scores ? ' y progreso borrado' : '') });
});
const md = (file) => marked.parse(fs.readFileSync(file, 'utf8'));
app.get('/api/lab/guides', (req, res) => {
  res.json(fs.readdirSync(path.join(DOCS, 'modules')).filter((f) => f.endsWith('.md')).sort().map((f) => {
    const first = fs.readFileSync(path.join(DOCS, 'modules', f), 'utf8').split('\n')[0].replace(/^#\s*/, '');
    return { id: f.replace(/\.md$/, ''), title: first };
  }));
});
app.get('/api/lab/guides/:id', (req, res) => {
  const f = path.join(DOCS, 'modules', path.basename(req.params.id) + '.md');
  if (!fs.existsSync(f)) return res.status(404).json({ error: 'Guía no encontrada' });
  res.json({ html: md(f) });
});
app.get('/api/lab/docs/:name', (req, res) => {
  const allowed = { checklist: 'CHECKLIST.md', plataformas: 'PLATAFORMAS.md', despliegue: 'DESPLIEGUE.md', appsecsweep: 'APPSECSWEEP.md' };
  const f = allowed[req.params.name];
  if (!f) return res.status(404).json({ error: 'No existe' });
  res.json({ html: md(path.join(DOCS, f)) });
});
app.get('/api/lab/appsecsweep/expected', (req, res) => res.sendFile(path.join(ROOT, 'appsecsweep', 'expected-findings.json')));

// ------------------------------------------------------------------ Módulos vulnerables
require('./modules/api')(app);
require('./modules/hybrid')(app);
require('./modules/gatekeeper')(app);
require('./modules/tokens')(app);
require('./modules/injection')(app);
require('./modules/oauth')(app);
require('./modules/graphql')(app);
require('./modules/llm')(app);
require('./modules/kyc')(app);
require('./modules/reverse')(app);

// Documentación de APIs (la v0 "olvidada" incluida)
app.get('/api/docs', (req, res) => res.json({ versions: ['/api/docs/v1/openapi.json'], deprecated: 'consultar a backoffice' }));
app.get('/api/docs/v1/openapi.json', (req, res) => res.sendFile(path.join(ROOT, 'appsecsweep', 'openapi-v1.json')));
app.get('/api/docs/v0/openapi.json', (req, res) => res.sendFile(path.join(ROOT, 'appsecsweep', 'openapi-v0.json')));

app.use(express.static(path.join(ROOT, 'public'), { extensions: ['html'] }));

// VULN (API8): manejador de errores verboso
app.use((err, req, res, next) => {
  res.status(err.status || 500).json({
    error: err.message,
    type: err.type,
    stack: err.stack && err.stack.split('\n').slice(0, 6),
    request: { method: req.method, path: req.path, contentType: req.headers['content-type'] },
    hint: `Para soporte nivel 2 adjunte el header X-Candela-Debug: ${app.locals.DEBUG_TOKEN} en GET /api/v1/debug/config`,
  });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`\n🕯️  Candela App escuchando en http://localhost:${PORT}`);
    console.log('   Usuario de laboratorio: pentester / Pentester123!');
    console.log('   Banca: /   Laboratorio (retos, guías, flags): /lab.html\n');
  });
}
module.exports = app;
