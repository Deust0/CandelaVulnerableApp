// JWE anidado, secretos del bundle JS (partner JWT, llave interna) y endpoints internos (objetivo de SSRF/XXE).
const crypto = require('crypto');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const jose = require('../lib/jose');
const keys = require('../lib/keys');
const { requireAuth } = require('../lib/auth');

// Deben coincidir con los valores ofuscados en client-src/app.js
const PARTNER_SECRET = 'cNd-pRtNr-7f3a9c2e-2026';
const INTERNAL_KEY = 'ik_live_candela_4d1f8e2b';

const isLoopback = (req) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);

module.exports = function (app) {
  // ---------------------------------------------------------------- JWE anidado (token de aprobación)
  app.post('/api/v1/transfers/approval-token', requireAuth, (req, res) => {
    const { toAccount, amount } = req.body || {};
    if (!store.accountByNumber(toAccount)) return res.status(400).json({ error: 'Destino inválido' });
    if (!(Number(amount) > 0 && Number(amount) <= 1000)) return res.status(400).json({ error: 'Pre-aprobación máxima S/ 1,000' });
    const inner = jose.sign({ sub: req.user.id, to: toAccount, maxAmount: Number(amount), purpose: 'transfer-approval' }, { expiresIn: 600 });
    const jwe = jose.jweEncrypt(inner, keys.enc.publicPem, { cty: 'JWT', kid: 'candela-enc-1' });
    res.json({ approvalToken: jwe, format: 'JWE(RSA-OAEP-256, A256GCM) que contiene un JWS RS256' });
  });

  app.post('/api/v1/transfers/approved', requireAuth, (req, res) => {
    let inner;
    try {
      inner = jose.jweDecrypt(String((req.body || {}).approvalToken || '')).plaintext;
    } catch (e) {
      return res.status(400).json({ error: 'Token de aprobación inválido: ' + e.message });
    }
    const [h, p, s] = inner.split('.');
    let header, payload;
    try { header = jose.jparse(h); payload = jose.jparse(p); } catch { return res.status(400).json({ error: 'JWS interno malformado' }); }
    // VULN: "si pudimos descifrarlo, es nuestro". Solo se verifica la firma si viene una.
    if (s) {
      if (header.alg !== 'RS256' || !crypto.verify('sha256', Buffer.from(h + '.' + p), keys.jwt.publicPem, jose.unb64u(s))) return res.status(400).json({ error: 'Firma interna inválida' });
    }
    if (payload.purpose !== 'transfer-approval') return res.status(400).json({ error: 'purpose inválido' });
    if (Number(payload.sub) !== req.user.id) return res.status(403).json({ error: 'El token no fue emitido para ti' });
    const from = store.accountsOf(req.user.id)[0];
    const r = app.locals.doTransfer(req.user, from.number, payload.to, Number(payload.maxAmount), 'Transferencia pre-aprobada', { enforceLimit: false });
    if (!r.error && !s && Number(payload.maxAmount) > 1000) r.flag = ch.solve('jwe-nested-unsigned');
    res.status(r.error ? 400 : 200).json(r);
  });

  // ---------------------------------------------------------------- Partner API (secreto en el bundle)
  app.get('/api/partner/v1/customers', (req, res) => {
    const t = String(req.headers.authorization || '').replace(/^Bearer\s+/, '');
    const [h, p, s] = t.split('.');
    if (!s) return res.status(401).json({ error: 'Se requiere token de partner (HS256)' });
    let header, payload;
    try { header = jose.jparse(h); payload = jose.jparse(p); } catch { return res.status(401).json({ error: 'token malformado' }); }
    if (header.alg !== 'HS256' || !jose.hmacOk(h + '.' + p, s, PARTNER_SECRET)) return res.status(401).json({ error: 'firma de partner inválida' });
    const scopes = String(payload.scope || '').split(' ');
    if (!scopes.includes('customers:read:all')) return res.status(403).json({ error: 'scope insuficiente', required: 'customers:read:all' });
    res.json({ partner: payload.partner, customers: store.db.users.map((u) => ({ id: u.id, fullName: u.fullName, documentNumber: u.documentNumber, phone: u.phone })), flag: ch.solve('js-partner-jwt') });
  });

  app.get('/api/internal/feature-flags', (req, res) => {
    if (req.headers['x-internal-key'] !== INTERNAL_KEY) return res.status(403).json({ error: 'x-internal-key inválida' });
    res.json({ flags: { bulkImportXml: true, assistantTools: ['get_balance', 'transfer', 'lookup_customer'], legacyApiV0: true, graphqlIntrospection: 'blocked-by-regex' }, flag: ch.solve('js-internal-key') });
  });

  // ---------------------------------------------------------------- Endpoints internos (solo loopback)
  app.get('/internal/core-banking/secrets', (req, res) => {
    if (!isLoopback(req)) return res.status(403).json({ error: 'Solo accesible desde la red interna' });
    res.type('text/plain').send('CORE-VAULT\nvault_token=hvs.CAESIJ' + crypto.createHash('sha1').update('vault').digest('hex').slice(0, 20) + '\ncore_db=postgres://core:Cnd3l4-C0r3!@10.0.3.12:5432/candela\n');
  });
  app.get('/internal/health', (req, res) => res.json({ ok: true, loopback: isLoopback(req) }));
};
