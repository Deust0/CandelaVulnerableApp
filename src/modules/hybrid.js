// Cifrado híbrido (RSA-OAEP + AES) estilo banca móvil: x-key / x-iv en headers y en query params, y JWE.
const crypto = require('crypto');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const jose = require('../lib/jose');
const keys = require('../lib/keys');
const { requireAuth } = require('../lib/auth');

const CLIENT_LIMIT = 5000;

function readEncrypted(req) {
  // Body: {data} + headers x-key / x-iv   |   Query: ?data=&x-key=&x-iv=
  const src = req.method === 'GET' ? req.query : req.body || {};
  return jose.hybridDecrypt({
    xKey: req.headers['x-key'] || req.query['x-key'],
    xIv: req.headers['x-iv'] || req.query['x-iv'],
    data: src.data,
  });
}

function sendEncrypted(req, res, obj, status = 200) {
  // VULN: la llave de respuesta la elige el CLIENTE (x-client-pubkey) sin prueba de posesión ni binding a la sesión
  const pubB64 = req.headers['x-client-pubkey'] || req.query['x-client-pubkey'];
  if (!pubB64) return res.status(400).json({ error: 'Falta x-client-pubkey (llave pública del dispositivo en base64 de PEM)' });
  let pem;
  try {
    pem = Buffer.from(String(pubB64), 'base64').toString('utf8');
    crypto.createPublicKey(pem);
  } catch {
    return res.status(400).json({ error: 'x-client-pubkey inválida' });
  }
  const enc = jose.hybridEncrypt(obj, pem);
  res.set('x-key', enc.xKey).set('x-iv', enc.xIv).set('Access-Control-Expose-Headers', 'x-key, x-iv');
  res.status(status).json({ data: enc.data });
}

module.exports = function (app) {
  // Handshake: el servidor publica su llave pública de cifrado
  app.get('/api/secure/handshake', (req, res) => {
    res.json({
      keyId: 'candela-enc-1',
      alg: 'RSA-OAEP-256 + A256CBC (x-key / x-iv)',
      publicKey: keys.enc.publicPem,
      responseEncryption: 'Las respuestas se cifran hacia la llave enviada en x-client-pubkey',
      issuedAt: new Date().toISOString(),
    });
  });

  // Perfil cifrado (consulta por query params). Contiene un campo que la UI no muestra.
  app.get('/api/secure/profile', requireAuth, (req, res) => {
    let q;
    try { q = readEncrypted(req); } catch (e) { return res.status(400).json({ error: 'No se pudo descifrar: ' + e.message }); }
    const u = req.user;
    sendEncrypted(req, res, {
      requestEcho: q,
      fullName: u.fullName,
      email: u.email,
      accounts: store.accountsOf(u.id).map((a) => ({ number: a.number, balance: a.balance })),
      _internal: { segment: 'retail', hiddenFlag: ch.flagFor('hyb-decrypt-own') },
    });
  });

  // Transferencia cifrada (body). El límite lo valida el navegador antes de cifrar.
  app.post('/api/secure/transfer', requireAuth, (req, res) => {
    let t;
    try { t = readEncrypted(req); } catch (e) { return res.status(400).json({ error: 'No se pudo descifrar: ' + e.message }); }
    // VULN: "si viene cifrado, viene de nuestra app" -> se confía en clientRiskCheck y no se revalida el límite
    if (t.clientRiskCheck !== 'PASSED') return sendEncrypted(req, res, { error: 'Validación de riesgo del dispositivo no aprobada' }, 400);
    const r = app.locals.doTransfer(req.user, t.fromAccount, t.toAccount, Number(t.amount), t.memo, { enforceLimit: false });
    if (!r.error && Number(t.amount) > CLIENT_LIMIT) r.flag = ch.solve('hyb-key-substitution');
    sendEncrypted(req, res, r, r.error ? 400 : 200);
  });

  // ---------------------------------------------------------------- Tickets AES-CBC sin MAC (bit flipping del IV)
  app.post('/api/secure/tickets', requireAuth, (req, res) => {
    const amt = Number((req.body || {}).amount);
    const to = String((req.body || {}).toAccount || '');
    if (!(amt > 0 && amt <= 500) || !Number.isInteger(amt)) return res.status(400).json({ error: 'Los tickets pre-aprobados son de 1 a 500 soles (enteros)' });
    if (!store.accountByNumber(to)) return res.status(400).json({ error: 'Destino inválido' });
    const plain = JSON.stringify({ amt: String(amt).padStart(5, '0'), to, uid: req.user.id, n: crypto.randomBytes(4).toString('hex') });
    const iv = crypto.randomBytes(16);
    const c = crypto.createCipheriv('aes-256-cbc', keys.ticketKey, iv);
    const ct = Buffer.concat([c.update(plain), c.final()]);
    res.json({ ticket: Buffer.concat([iv, ct]).toString('base64'), approvedAmount: amt, note: 'Formato: base64(iv[16] || AES-256-CBC(json))', plaintextFormat: '{"amt":"00100","to":"CA-xxxx","uid":N,"n":"..."}' });
  });
  const used = new Set();
  app.post('/api/secure/tickets/confirm', requireAuth, (req, res) => {
    const raw = Buffer.from(String((req.body || {}).ticket || ''), 'base64');
    if (raw.length < 32) return res.status(400).json({ error: 'Ticket inválido' });
    let t;
    try {
      const d = crypto.createDecipheriv('aes-256-cbc', keys.ticketKey, raw.subarray(0, 16));
      const pt = Buffer.concat([d.update(raw.subarray(16)), d.final()]).toString('latin1');
      t = JSON.parse(pt);
    } catch (e) {
      return res.status(400).json({ error: 'Ticket corrupto: ' + e.message });
    }
    if (t.uid !== req.user.id) return res.status(403).json({ error: 'El ticket no es tuyo' });
    const id = raw.subarray(16).toString('hex');
    if (used.has(id)) return res.status(409).json({ error: 'Ticket ya usado' });
    const amount = Number(t.amt);
    if (!(amount > 0)) return res.status(400).json({ error: 'Monto inválido en ticket', decoded: t });
    used.add(id);
    const from = store.accountsOf(req.user.id)[0];
    const r = app.locals.doTransfer(req.user, from.number, t.to, amount, 'Ticket pre-aprobado', { enforceLimit: false });
    if (!r.error && amount > 500) r.flag = ch.solve('hyb-cbc-iv-flip');
    res.status(r.error ? 400 : 200).json({ decoded: t, ...r });
  });

  // ---------------------------------------------------------------- JWE en body y query params
  app.get('/.well-known/jwks.json', (req, res) => res.json({ keys: [keys.jwt.jwk, keys.enc.jwk] }));

  // Estado de cuenta: GET /api/secure/jwe/statement?jwe=<compact JWE>
  app.get('/api/secure/jwe/statement', (req, res) => handleJwe(req, res, String(req.query.jwe || '')));
  app.post('/api/secure/jwe/statement', (req, res) => handleJwe(req, res, String((req.body || {}).jwe || '')));

  function handleJwe(req, res, jwe) {
    let header, payload;
    try {
      const d = jose.jweDecrypt(jwe);
      header = d.header;
      payload = JSON.parse(d.plaintext);
    } catch (e) {
      return res.status(400).json({ error: 'JWE inválido: ' + e.message });
    }
    // VULN 1: identidad tomada del payload cifrado ("solo nuestra app puede cifrar"... falso, la llave es pública)
    const u = store.userById(payload.sub);
    if (!u) return res.status(404).json({ error: 'sub desconocido' });
    // VULN 2: la respuesta se cifra hacia el jwk embebido en el header de la petición
    if (!header.jwk) return res.status(400).json({ error: 'El header protegido debe incluir jwk (llave del dispositivo para cifrar la respuesta)' });
    let pub;
    try { pub = crypto.createPublicKey({ key: header.jwk, format: 'jwk' }); } catch { return res.status(400).json({ error: 'jwk inválido' }); }
    const statement = {
      customer: u.fullName,
      accounts: store.accountsOf(u.id),
      last: store.db.transactions.filter((t) => store.accountsOf(u.id).some((a) => a.id === t.accountId)).slice(-5),
    };
    const auth = req.headers.authorization ? 'bearer-presente' : 'sin-sesion';
    if (u.username === 'valentina') {
      statement.privateBankerNote = ch.flagFor('hyb-jwe-query-confused');
      ch.solve('hyb-jwe-query-confused');
    }
    res.json({ jwe: jose.jweEncrypt(JSON.stringify(statement), pub, { kid: header.jwk.kid || 'device' }), auth });
  }
};
