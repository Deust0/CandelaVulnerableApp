// Núcleo bancario REST: OWASP API Top 10, Mass Assignment, JSON interoperability y Rate limiting.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const jose = require('../lib/jose');
const jsonfirst = require('../lib/jsonfirst');
const { issue, requireAuth } = require('../lib/auth');

const { sha256 } = store;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const LEGACY_SECRET = 'candela2019';
const DEBUG_TOKEN = 'dbg-' + crypto.createHash('md5').update(process.env.FLAG_SEED || 'x').digest('hex').slice(0, 12);
const UPLOADS = path.join(__dirname, '..', '..', 'public', 'uploads');
fs.mkdirSync(UPLOADS, { recursive: true });

const refCode = (u) => 'REF-' + u.username.toUpperCase();
const mask = (s) => String(s).replace(/\d(?=\d{3})/g, '*');

function deepMerge(target, src) {
  // VULN (ma-proto-pollution): no filtra __proto__ / constructor / prototype
  for (const k in src) {
    if (src[k] && typeof src[k] === 'object' && !Array.isArray(src[k])) {
      if (!target[k] || typeof target[k] !== 'object') target[k] = {};
      deepMerge(target[k], src[k]);
    } else target[k] = src[k];
  }
  return target;
}

module.exports = function (app) {
  // ------------------------------------------------------------------ Autenticación
  app.post('/api/v1/auth/login', (req, res) => {
    const { username, password } = req.body || {};
    const u = store.userByName(String(username || ''));
    // Buena práctica: mismo mensaje para usuario inexistente / contraseña incorrecta
    if (!u || u.password !== sha256(password)) return res.status(401).json({ error: 'Credenciales inválidas' });
    res.json({ token: issue(u), user: store.publicUser(u) });
  });

  // VULN (ma-register-admin / api6): Object.assign con el body completo + referidos sin anti-automatización
  app.post('/api/v1/auth/register', (req, res) => {
    const body = { ...(req.body || {}) };
    if (!body.username || !body.password) return res.status(400).json({ error: 'username y password son obligatorios' });
    if (store.userByName(body.username)) return res.status(409).json({ error: 'El usuario ya existe' });
    if (String(body.password).length < 8) return res.status(400).json({ error: 'La contraseña debe tener al menos 8 caracteres' });
    delete body.id;
    const u = store.createUser({});
    Object.assign(u, body, { password: sha256(body.password) });
    const resp = { message: 'Cuenta creada', user: store.publicUser(u), token: issue(u) };
    if (u.role === 'admin') resp.flag = ch.solve('ma-register-admin');
    if (body.referralCode) {
      const ref = store.db.users.find((x) => refCode(x) === body.referralCode && x.id !== u.id);
      if (ref) {
        store.db.referrals.push({ referrerId: ref.id, newUserId: u.id });
        const acc = store.accountsOf(ref.id)[0];
        acc.balance += 50;
        store.addTx(acc.id, 'Bono por referido', 50, 'Nuevo cliente: ' + u.username);
      }
    }
    res.status(201).json(resp);
  });

  // ------------------------------------------------------------------ API2: reseteo con token predecible
  app.post('/api/v1/auth/forgot', (req, res) => {
    res.json({ message: 'Si el usuario existe, enviamos un enlace de recuperación a su correo registrado.' });
  });
  app.post('/api/v1/auth/reset', (req, res) => {
    const { username, token, newPassword } = req.body || {};
    const u = store.userByName(String(username || ''));
    const minute = Math.floor(Date.now() / 60000);
    const valid = [minute, minute - 1].map((m) => crypto.createHash('sha1').update(`${username}:${m}`).digest('hex'));
    if (!u || !valid.includes(String(token))) return res.status(400).json({ error: 'Token inválido o expirado' });
    if (!newPassword || String(newPassword).length < 8) return res.status(400).json({ error: 'Contraseña débil' });
    u.password = sha256(newPassword);
    const r = { message: 'Contraseña actualizada' };
    if (u.username === 'valentina') r.flag = ch.solve('api2-broken-auth');
    res.json(r);
  });

  // ------------------------------------------------------------------ Rate limit: OTP por SMS
  const attempts = new Map(); // clave -> {n, first}
  app.post('/api/v1/auth/otp/request', (req, res) => {
    const u = store.userByName(String((req.body || {}).username || ''));
    if (u) store.db.otps[u.username] = { code: String(crypto.randomInt(0, 10000)).padStart(4, '0'), created: Date.now() };
    res.json({ message: 'Si el usuario existe enviamos un OTP de 4 dígitos por SMS', phone: u ? mask(u.phone) : undefined, expiresIn: 600 });
  });
  app.post('/api/v1/auth/otp/verify', (req, res) => {
    // VULN (rl-otp-xff): el cliente se identifica por X-Forwarded-For si viene presente
    const clientKey = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
    const now = Date.now();
    const a = attempts.get(clientKey) || { n: 0, first: now };
    if (now - a.first > 10 * 60000) { a.n = 0; a.first = now; }
    if (a.n >= 5) {
      res.set('Retry-After', '600');
      return res.status(429).json({ error: 'Demasiados intentos desde tu IP. Intenta en 10 minutos.', yourIp: clientKey });
    }
    a.n++;
    attempts.set(clientKey, a);
    const { username, otp, newPassword } = req.body || {};
    const rec = store.db.otps[username];
    if (!rec || now - rec.created > 600000 || rec.code !== String(otp)) return res.status(400).json({ error: 'OTP incorrecto', remaining: 5 - a.n });
    delete store.db.otps[username];
    const u = store.userByName(username);
    if (newPassword) u.password = sha256(newPassword);
    attempts.delete(clientKey);
    const r = { message: 'OTP válido. Contraseña actualizada.' };
    if (username === 'mateo') r.flag = ch.solve('rl-otp-xff');
    res.json(r);
  });

  // Ejemplo NO vulnerable (para comparar): bloqueo por cuenta, no por IP, contador atómico.
  const pinFails = new Map();
  app.post('/api/v1/auth/pin/verify', requireAuth, (req, res) => {
    const f = pinFails.get(req.user.id) || 0;
    if (f >= 3) return res.status(423).json({ error: 'Tarjeta bloqueada por intentos fallidos. Acércate a una agencia.', secureDesign: 'Bloqueo por identidad (cuenta), no por IP/headers; no se resetea al cambiar de IP ni de sesión.' });
    if (sha256((req.body || {}).pin) !== req.user.pinHash) {
      pinFails.set(req.user.id, f + 1);
      return res.status(400).json({ error: 'PIN incorrecto', remaining: 2 - f });
    }
    pinFails.delete(req.user.id);
    res.json({ ok: true });
  });

  // ------------------------------------------------------------------ Usuarios
  app.get('/api/v1/users/me', requireAuth, (req, res) => {
    res.json({ ...store.publicUser(req.user), referralCode: refCode(req.user), tokenVerifiedVia: req.tokenInfo.via, flag: req.solvedNow });
  });

  // VULN (ma-profile-tier): asignación masiva en el perfil
  app.patch('/api/v1/users/me', requireAuth, (req, res) => {
    const u = store.userById(req.user.id);
    const body = { ...(req.body || {}) };
    for (const k of ['id', 'username', 'password']) delete body[k];
    Object.assign(u, body);
    const r = { message: 'Perfil actualizado', user: store.publicUser(u) };
    if (u.accountTier === 'black' || Number(u.dailyTransferLimit) > 5000 || u.role === 'admin') r.flag = ch.solve('ma-profile-tier');
    res.json(r);
  });

  app.post('/api/v1/users/me/preferences', requireAuth, (req, res) => {
    const u = store.userById(req.user.id);
    u.preferences = deepMerge(u.preferences || {}, req.body || {});
    res.json({ message: 'Preferencias guardadas', preferences: u.preferences });
  });

  app.get('/api/v1/staff/dashboard', requireAuth, (req, res) => {
    if (!req.user.isStaff) return res.status(403).json({ error: 'Solo personal de Candela (isStaff)' });
    const own = Object.prototype.hasOwnProperty.call(req.user, 'isStaff');
    res.json({ message: 'Bienvenido al panel de staff', polluted: !own, flag: own ? undefined : ch.solve('ma-proto-pollution') });
  });

  // VULN (api3-bopla): perfil "público" que devuelve el objeto completo
  app.get('/api/v1/users/:id/public', requireAuth, (req, res) => {
    const u = store.userById(req.params.id);
    if (!u) return res.status(404).json({ error: 'No existe' });
    const out = { ...u };
    delete out.password;
    if (u.username === 'valentina') out.internalRiskNotes = 'VIP - código de escalamiento: ' + ch.flagFor('api3-bopla');
    res.json(out);
  });

  // Avatar (subida "segura": solo valida extensión declarada en el nombre... y nada más)
  app.post('/api/v1/users/me/avatar', requireAuth, (req, res) => {
    const { filename, contentBase64 } = req.body || {};
    if (!filename || !contentBase64) return res.status(400).json({ error: 'filename y contentBase64 requeridos' });
    const safe = String(filename).replace(/[^a-zA-Z0-9._-]/g, '_');
    const name = `${req.user.id}-${Date.now()}-${safe}`;
    fs.writeFileSync(path.join(UPLOADS, name), Buffer.from(contentBase64, 'base64'));
    res.json({ url: '/uploads/' + name });
  });

  // ------------------------------------------------------------------ Cuentas / movimientos
  app.get('/api/v1/accounts', requireAuth, (req, res) => res.json(store.accountsOf(req.user.id)));

  // VULN (api1-bola): no se valida que la cuenta pertenezca al usuario
  app.get('/api/v1/accounts/:id', requireAuth, (req, res) => {
    const a = store.accountByNumber(req.params.id);
    if (!a) return res.status(404).json({ error: 'Cuenta no encontrada' });
    const out = { ...a, owner: store.userById(a.ownerId).fullName };
    if (a.ownerId !== req.user.id) out.flag = ch.solve('api1-bola');
    res.json(out);
  });

  // VULN (api4-resource): limit sin tope
  app.get('/api/v1/transactions', requireAuth, (req, res) => {
    const limit = Number(req.query.limit || 20);
    const mine = store.accountsOf(req.user.id).map((a) => a.id);
    let txs = store.db.transactions.filter((t) => mine.includes(t.accountId)).sort((a, b) => b.id - a.id);
    const r = { limit, count: 0, items: [] };
    if (limit > 10000) {
      // Simula una consulta costosa al core: se generan registros "históricos"
      const hist = Array.from({ length: Math.min(limit, 200000) }, (_, i) => ({ id: -i, accountId: mine[0], description: 'Histórico', amount: 0 }));
      txs = txs.concat(hist);
      r.flag = ch.solve('api4-resource');
      r.warning = 'El servidor generó ' + hist.length + ' registros en una sola respuesta';
    }
    r.items = txs.slice(0, limit);
    r.count = r.items.length;
    res.json(r);
  });

  // Transferencia estándar (bien implementada: valida dueño, saldo y límite en el servidor)
  app.post('/api/v1/transfers', requireAuth, (req, res) => {
    const { fromAccount, toAccount, amount, memo } = req.body || {};
    const r = doTransfer(req.user, fromAccount, toAccount, Number(amount), memo, { enforceLimit: true });
    res.status(r.error ? 400 : 200).json(r);
  });

  function doTransfer(user, fromNum, toNum, amount, memo, { enforceLimit = true, limit } = {}) {
    const from = store.accountByNumber(fromNum);
    const to = store.accountByNumber(toNum);
    if (!from || !to) return { error: 'Cuenta origen o destino inválida' };
    if (from.ownerId !== user.id) return { error: 'La cuenta origen no te pertenece' };
    if (!Number.isFinite(amount) || amount <= 0) return { error: 'Monto inválido' };
    const lim = limit ?? Math.min(user.dailyTransferLimit || 5000, 5000);
    if (enforceLimit && amount > lim) return { error: `Excede tu límite por operación (S/ ${lim})` };
    if (from.balance < amount) return { error: 'Saldo insuficiente' };
    from.balance -= amount;
    to.balance += amount;
    store.addTx(from.id, 'Transferencia a ' + to.number, -amount, memo || '');
    store.addTx(to.id, 'Transferencia de ' + from.number, amount, memo || '');
    return { ok: true, operation: crypto.randomUUID(), from: from.number, to: to.number, amount, newBalance: from.balance };
  }
  app.locals.doTransfer = doTransfer;

  // ------------------------------------------------------------------ JSON interoperability
  app.post('/api/v1/transfers/quick', requireAuth, (req, res) => {
    const raw = req.rawBody || '';
    let validated;
    try { validated = jsonfirst.parse(raw); } catch (e) { return res.status(400).json({ error: 'JSON inválido (validador): ' + e.message }); }
    // Validador ("gateway"): límite de transferencias rápidas S/ 1,000
    const amtV = parseInt(String(validated.amount), 10);
    if (!(amtV > 0) || amtV > 1000) return res.status(400).json({ error: 'Las transferencias rápidas tienen un límite de S/ 1,000', validatorSaw: validated.amount });
    // Ejecutor ("core"): usa su propio parser
    const exec = JSON.parse(raw);
    const amount = Number(exec.amount);
    const r = doTransfer(req.user, exec.fromAccount, exec.toAccount, amount, exec.memo, { enforceLimit: false });
    if (r.error) return res.status(400).json({ ...r, validatorSaw: validated.amount, executorSaw: exec.amount });
    r.validatorSaw = validated.amount;
    r.executorSaw = exec.amount;
    if (amount > 1000) {
      const dup = (raw.match(/"amount"\s*:/g) || []).length > 1;
      r.flag = ch.solve(dup ? 'json-dup-keys' : 'json-number-parse');
    }
    res.json(r);
  });

  // ------------------------------------------------------------------ Race condition: cupón
  app.post('/api/v1/promos/redeem', requireAuth, async (req, res) => {
    const c = store.db.coupons.find((x) => x.code === String((req.body || {}).code || '').toUpperCase());
    if (!c) return res.status(404).json({ error: 'Cupón inválido' });
    if (c.redeemedBy.includes(req.user.id)) return res.status(409).json({ error: 'Ya canjeaste este cupón' });
    await sleep(250); // "llamada al core bancario" => ventana de carrera (TOCTOU)
    c.redeemedBy.push(req.user.id);
    const acc = store.accountsOf(req.user.id)[0];
    acc.balance += c.amount;
    store.addTx(acc.id, 'Cupón ' + c.code, c.amount);
    const times = c.redeemedBy.filter((x) => x === req.user.id).length;
    res.json({ message: `Cupón aplicado: +S/ ${c.amount}`, timesRedeemed: times, flag: times > 1 ? ch.solve('rl-race-coupon') : undefined });
  });

  // ------------------------------------------------------------------ API5 BFLA
  app.use((req, res, next) => {
    // VULN (api5-bfla): comparación de ruta sensible a mayúsculas; el router de Express no lo es
    if (req.path.startsWith('/api/v1/admin') && (!req.user || req.user.role !== 'admin')) return res.status(403).json({ error: 'Solo administradores' });
    next();
  });
  app.get('/api/v1/admin/users', requireAuth, (req, res) => {
    const r = { users: store.db.users.map(store.publicUser) };
    if (req.user.role !== 'admin') r.flag = ch.solve('api5-bfla');
    res.json(r);
  });
  app.get('/api/v1/admin/stats', requireAuth, (req, res) => {
    res.json({ customers: store.db.users.length, deposits: store.db.accounts.reduce((s, a) => s + a.balance, 0), tokenAcceptedVia: req.tokenInfo.via, flag: req.solvedNow });
  });

  // ------------------------------------------------------------------ API6 referidos
  app.get('/api/v1/referrals', requireAuth, (req, res) => {
    const n = store.db.referrals.filter((r) => r.referrerId === req.user.id).length;
    res.json({ referralCode: refCode(req.user), referrals: n, earned: n * 50, flag: n >= 5 ? ch.solve('api6-business-flow') : undefined });
  });

  // ------------------------------------------------------------------ API7 SSRF
  app.post('/api/v1/statements/import', requireAuth, async (req, res) => {
    const url = String((req.body || {}).url || '');
    if (!/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'Solo se permiten URLs http(s)' });
    if (/localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\]|169\.254|metadata/i.test(url)) return res.status(400).json({ error: 'Host bloqueado por política anti-SSRF' });
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(4000), redirect: 'manual' });
      const text = (await r.text()).slice(0, 3000);
      const out = { status: r.status, preview: text };
      if (text.includes('CORE-VAULT')) out.flag = ch.solve('api7-ssrf');
      res.json(out);
    } catch (e) {
      res.status(502).json({ error: 'No se pudo descargar: ' + e.message });
    }
  });

  // ------------------------------------------------------------------ API8 debug
  app.get('/api/v1/debug/config', (req, res) => {
    if (req.headers['x-candela-debug'] !== DEBUG_TOKEN) return res.status(404).json({ error: 'Not Found' });
    res.json({ env: process.env.NODE_ENV || 'staging', db: 'postgres://core:core@10.0.3.12/candela', flag: ch.solve('api8-misconfig') });
  });
  app.locals.DEBUG_TOKEN = DEBUG_TOKEN;

  // ------------------------------------------------------------------ API9 v0 legacy
  app.post('/api/v0/login', (req, res) => {
    const { username, password } = req.body || {};
    const u = store.userByName(String(username || ''));
    if (!u || u.password !== sha256(password)) return res.status(401).json({ error: 'bad credentials' });
    res.json({ token: jose.sign({ sub: u.id, username: u.username, role: u.role, legacy: true }, { alg: 'HS256', key: LEGACY_SECRET, kid: null }) });
  });
  app.get('/api/v0/accounts/:id', (req, res) => {
    const a = store.accountByNumber(req.params.id);
    if (!a) return res.status(404).json({ error: 'not found' });
    res.json({ ...a, deprecated: true, flag: ch.solve('api9-inventory') });
  });
  app.get('/api/v0/admin/export', (req, res) => {
    const t = String(req.headers.authorization || '').replace('Bearer ', '');
    const [h, p, s] = t.split('.');
    if (!s || !jose.hmacOk(h + '.' + p, s, LEGACY_SECRET)) return res.status(401).json({ error: 'invalid legacy token' });
    const payload = jose.jparse(p);
    if (payload.role !== 'admin') return res.status(403).json({ error: 'admin only' });
    res.json({ export: store.db.users.map(store.publicUser), flag: ch.solve('jwt-weak-secret') });
  });

  // ------------------------------------------------------------------ API10 consumo inseguro de terceros
  const directory = { '002': { bankName: 'Banco Andino', verified: true, highValueTrusted: false }, '011': { bankName: 'Caja Sur', verified: true, highValueTrusted: false } };
  app.get('/thirdparty/bank-directory/lookup', (req, res) => {
    const e = directory[req.query.code];
    if (!e) return res.status(404).json({ error: 'Banco no encontrado' });
    res.json({ code: req.query.code, ...e });
  });
  // "API pública" del tercero: cualquiera puede proponer/actualizar entradas
  app.post('/thirdparty/bank-directory/entries', (req, res) => {
    const { code, ...rest } = req.body || {};
    if (!code) return res.status(400).json({ error: 'code requerido' });
    directory[code] = { ...(directory[code] || {}), ...rest };
    res.status(201).json({ code, ...directory[code] });
  });
  app.post('/api/v1/beneficiaries', requireAuth, async (req, res) => {
    const { accountNumber, bankCode, alias } = req.body || {};
    if (!accountNumber || !bankCode) return res.status(400).json({ error: 'accountNumber y bankCode requeridos' });
    try {
      const port = process.env.PORT || 3000;
      const r = await fetch(`http://127.0.0.1:${port}/thirdparty/bank-directory/lookup?code=${encodeURIComponent(bankCode)}`);
      if (!r.ok) return res.status(400).json({ error: 'Banco destino desconocido' });
      const info = await r.json();
      // VULN: se copian ciegamente los atributos de confianza del tercero
      const b = { id: crypto.randomUUID(), ownerId: req.user.id, accountNumber, alias: alias || '', ...info };
      store.db.beneficiaries.push(b);
      if (b.highValueTrusted === true || b.highValueTrusted === 'true') b.flag = ch.solve('api10-unsafe-consumption');
      res.status(201).json(b);
    } catch (e) {
      res.status(502).json({ error: e.message });
    }
  });
  app.get('/api/v1/beneficiaries', requireAuth, (req, res) => res.json(store.db.beneficiaries.filter((b) => b.ownerId === req.user.id)));
};
