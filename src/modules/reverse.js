// API v2 de transferencias programadas: payload ofuscado (XOR) + firma HMAC calculada en el navegador.
// La seguridad depende de que "nadie pueda generar la firma"... pero el secreto vive en el JS del cliente.
const crypto = require('crypto');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const { requireAuth } = require('../lib/auth');

// Debe coincidir con public/js/vendor.sec.min.js
const K2 = 'Cnd14l3d4-v2-1f2e';
const CLIENT_LIMIT = 10000;

function k1(deviceId) {
  return crypto.createHash('sha256').update(String(deviceId) + K2).digest().subarray(0, 16);
}

module.exports = function (app) {
  app.post('/api/secure/v2/transfer', requireAuth, (req, res) => {
    const ts = Number(req.headers['x-candela-ts']);
    const sig = String(req.headers['x-candela-signature'] || '');
    const dev = String(req.headers['x-device-id'] || '');
    const p = String((req.body || {}).p || '');
    if (!ts || !sig || !dev || !p) return res.status(400).json({ error: 'Faltan x-candela-ts, x-candela-signature, x-device-id o p' });
    if (Math.abs(Date.now() - ts) > 5 * 60000) return res.status(400).json({ error: 'Timestamp fuera de ventana (anti-replay)' });
    const expected = crypto.createHmac('sha256', K2).update(ts + '.' + p).digest('hex');
    if (expected !== sig) return res.status(401).json({ error: 'Firma inválida' });
    const key = k1(dev);
    const raw = Buffer.from(p, 'base64');
    const plain = Buffer.from(raw.map((b, i) => b ^ key[i % key.length])).toString('utf8');
    let t;
    try { t = JSON.parse(plain); } catch { return res.status(400).json({ error: 'Payload no decodificable' }); }
    const from = store.accountByNumber(t.fromAccount);
    if (!from || from.ownerId !== req.user.id) return res.status(403).json({ error: 'Cuenta origen inválida' });
    // VULN: el límite de S/ 10,000 solo se valida en el cliente; el servidor confía en la firma
    const r = { status: 'SCHEDULED', id: crypto.randomUUID(), fromAccount: t.fromAccount, toAccount: t.toAccount, amount: Number(t.amount), executeOn: t.date || 'mañana' };
    if (Number(t.amount) > CLIENT_LIMIT) r.flag = ch.solve('re-signed-payload');
    res.json(r);
  });
};
