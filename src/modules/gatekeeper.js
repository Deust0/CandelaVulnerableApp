// Gatekeeper v3 (estilo gatekeeper real de banca): x-key = RSA-OAEP-256(llave AES de 32 bytes), x-iv = IV de 12 bytes,
// data = JWE compacto {"alg":"dir","enc":"A256GCM"} cifrado con esa llave y con el MISMO IV que viaja en x-iv.
// La respuesta se cifra con la misma llave e IV del request (SAME_KEY).
// Es el esquema "JWE_DIR" de la extensión de Burp AppSecSweep (v0.5+), para practicarlo de punta a punta.
const crypto = require('crypto');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const keys = require('../lib/keys');
const { requireAuth } = require('../lib/auth');

const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
const b64u = (b) => Buffer.from(b).toString('base64url');
const dec = (s) => Buffer.from(String(s), 'base64'); // Node acepta Base64 y Base64URL
const DIR_HEADER = b64u(JSON.stringify({ alg: 'dir', enc: 'A256GCM' }));

class GkError extends Error {
  constructor(code, msg) { super(msg); this.code = code; }
}

function openSession(req) {
  const xKey = req.headers['x-key'];
  const xIv = req.headers['x-iv'];
  if (!xKey) throw new GkError('GK-401', 'Falta x-key');
  if (!xIv) throw new GkError('GK-402', 'Falta x-iv');
  let key;
  try { key = crypto.privateDecrypt({ key: keys.enc.privatePem, ...OAEP }, dec(xKey)); } catch { throw new GkError('GK-403', 'x-key no se pudo descifrar con la llave del gatekeeper'); }
  if (key.length !== 32) throw new GkError('GK-404', 'La llave de sesión debe ser de 32 bytes');
  const iv = dec(xIv);
  if (iv.length !== 12) throw new GkError('GK-405', 'x-iv debe ser de 12 bytes');
  return { key, iv };
}

function openJwe(jwe, s) {
  const p = String(jwe || '').split('.');
  if (p.length !== 5) throw new GkError('GK-410', 'data debe ser un JWE compacto de 5 partes');
  let h;
  try { h = JSON.parse(Buffer.from(p[0], 'base64url').toString()); } catch { throw new GkError('GK-411', 'Header JWE inválido'); }
  if (h.alg !== 'dir' || h.enc !== 'A256GCM') throw new GkError('GK-412', 'Solo se acepta alg=dir, enc=A256GCM');
  if (p[1] !== '') throw new GkError('GK-413', 'Con alg=dir la llave cifrada del JWE va vacía');
  const iv = Buffer.from(p[2], 'base64url');
  if (!iv.equals(s.iv)) throw new GkError('GK-414', 'El IV del JWE no coincide con x-iv');
  const tag = Buffer.from(p[4], 'base64url');
  if (tag.length !== 16) throw new GkError('GK-415', 'Tag GCM inválido');
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', s.key, iv);
    d.setAAD(Buffer.from(p[0], 'ascii'));
    d.setAuthTag(tag);
    return Buffer.concat([d.update(Buffer.from(p[3], 'base64url')), d.final()]).toString('utf8');
  } catch { throw new GkError('GK-416', 'No se pudo descifrar data (tag GCM inválido)'); }
}

function sealJwe(obj, s) {
  // ⚠️ Reutiliza llave + IV del request para la respuesta (nonce reuse en GCM). Se reporta como observación.
  const c = crypto.createCipheriv('aes-256-gcm', s.key, s.iv);
  c.setAAD(Buffer.from(DIR_HEADER, 'ascii'));
  const ct = Buffer.concat([c.update(JSON.stringify(obj)), c.final()]);
  return [DIR_HEADER, '', b64u(s.iv), b64u(ct), b64u(c.getAuthTag())].join('.');
}

function view(a) {
  const owner = store.userById(a.ownerId);
  return { accountId: a.id, number: a.number, type: a.type, currency: a.currency, balance: a.balance, holder: owner && owner.fullName, cci: '002-' + String(a.id).padStart(3, '0') + '-0019' + a.id + '-77' };
}

module.exports = function (app) {
  app.get('/api/gk/v3/handshake', (req, res) => {
    res.json({
      gatekeeper: 'candela-gk-v3',
      kid: 'candela-enc-1',
      publicKey: keys.enc.publicPem,
      esquema: {
        'x-key': 'Base64URL( RSA-OAEP-256 con SHA-256 y MGF1-SHA256 ( llave AES de 32 bytes, binaria ) )',
        'x-iv': 'Base64URL( IV de 12 bytes )',
        body: '{"data":"<JWE compacto>"} con header {"alg":"dir","enc":"A256GCM"}, llave cifrada vacía y el MISMO IV de x-iv',
        respuesta: '{"data":"<JWE>"} con la misma llave e IV del request',
      },
    });
  });

  // Detalle de cuenta detrás del gatekeeper. Body lógico: {"accountId": 1003}
  app.post('/api/gk/v3/accounts/detail', requireAuth, (req, res) => {
    const body = req.body || {};
    // VULN 1 (modo contingencia): sin x-key ni x-iv el gatekeeper asume que "data" viene en claro (o el JSON lógico
    // completo) y lo deja pasar al microservicio.
    if (!req.headers['x-key'] && !req.headers['x-iv']) {
      let plain = body;
      if (typeof body.data === 'string') {
        try { plain = JSON.parse(body.data); } catch { return res.status(400).json({ codigo: 'GK-401', mensaje: 'Falta x-key' }); }
      } else if (body.data && typeof body.data === 'object') plain = body.data;
      const a = store.accountByNumber(plain.accountId);
      if (!a) return res.status(404).json({ codigo: 'MS-404', mensaje: 'Cuenta no encontrada' });
      // En contingencia el microservicio sí valida al dueño (nadie espera tráfico en claro... salvo el pentester)
      if (a.ownerId !== req.user.id) return res.status(403).json({ codigo: 'MS-403', mensaje: 'La cuenta no pertenece al cliente' });
      res.set('x-gk-mode', 'contingencia');
      return res.json({ ...view(a), gatekeeper: 'bypass', flag: ch.solve('gk-plaintext-fallback') });
    }

    let s, logical;
    try {
      s = openSession(req);
      logical = JSON.parse(openJwe(body.data, s));
    } catch (e) {
      if (e instanceof GkError) return res.status(400).json({ codigo: e.code, mensaje: e.message });
      return res.status(400).json({ codigo: 'GK-420', mensaje: 'El texto descifrado no es JSON' });
    }
    // Sin anti-replay: el mismo x-key/x-iv/data puede reenviarse indefinidamente (AppSecSweep lo marca en REPLAY).
    const a = store.accountByNumber(logical.accountId);
    if (!a) return res.json({ data: sealJwe({ codigo: 'MS-404', mensaje: 'Cuenta no encontrada' }, s) });
    // VULN 2: "si llegó cifrado, ya pasó por el gatekeeper": el microservicio no valida que la cuenta sea del cliente.
    const out = view(a);
    if (a.ownerId !== req.user.id) out.flag = ch.solve('gk-bola-cifrado');
    res.json({ data: sealJwe(out, s) });
  });
};
