// API GraphQL de Candela: introspección "bloqueada", BOLA, brute force con aliases/batching, BFLA y profundidad.
const { buildSchema, graphql, parse, Kind } = require('graphql');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const keys = require('../lib/keys');
const { issue } = require('../lib/auth');

const schema = buildSchema(`
  """API GraphQL de Candela App (v2.3)"""
  type Query {
    me: User
    myAccounts: [Account]
    account(number: String!): Account
    user(id: Int!): User
    _internalConfig: InternalConfig
  }
  type Mutation {
    "Inicio de sesión de la app web y móvil. Solo por el canal cifrado (tau/phi/kappa)."
    login(username: String!, password: String, authMethod: String, biometricResult: String, deviceId: String): LoginResult
    updateNickname(accountNumber: String!, nickname: String!): Account
    verifyCardPin(cardId: Int!, pin: String!): PinResult
    "Solo backoffice. No expuesto en la app."
    setUserRole(userId: Int!, role: String!): User
  }
  type User { id: Int, username: String, fullName: String, role: String, kycStatus: String, accounts: [Account] }
  type Account { number: String, type: String, currency: String, balance: Float, nickname: String, privateNotes: String, owner: User }
  type LoginResult { ok: Boolean, token: String, message: String, user: User, auditRef: String }
  type PinResult { valid: Boolean, message: String, flag: String }
  """Configuración interna. FLAG: ${ch.flagFor('gql-introspection')}"""
  type InternalConfig { introspection: Boolean, pinRateLimitPerMinute: Int }
`);

const pinWindow = new Map(); // userId -> [timestamps] (límite por PETICIÓN HTTP)

function depth(node, d = 0) {
  if (!node.selectionSet) return d;
  return Math.max(...node.selectionSet.selections.map((s) => depth(s, d + 1)));
}

function mkAccount(a, ctx) {
  if (!a) return null;
  return {
    ...a,
    owner: () => mkUser(store.userById(a.ownerId), ctx),
    privateNotes: () => {
      if (a.number === 'CA-1002') {
        if (ctx.user && ctx.user.id !== a.ownerId) ch.solve('gql-bola');
        return 'Cliente prefiere contacto por WhatsApp. ' + ch.flagFor('gql-bola');
      }
      return 'Sin notas';
    },
  };
}
function mkUser(u, ctx) {
  if (!u) return null;
  return { ...store.publicUser(u), accounts: () => store.accountsOf(u.id).map((a) => mkAccount(a, ctx)) };
}

const root = {
  me: (_, ctx) => mkUser(ctx.user, ctx),
  myAccounts: (_, ctx) => (ctx.user ? store.accountsOf(ctx.user.id).map((a) => mkAccount(a, ctx)) : null),
  account: ({ number }, ctx) => mkAccount(store.accountByNumber(number), ctx), // VULN: sin validar dueño
  user: ({ id }, ctx) => mkUser(store.userById(id), ctx),
  login: (args, ctx) => {
    if (!ctx.secure) throw new Error('El inicio de sesión solo está disponible desde la app (canal cifrado)');
    // Referencia de auditoría que solo ve quien puede descifrar la respuesta
    const auditRef = 'AUD-' + Date.now().toString(36).toUpperCase() + ' ' + ch.flagFor('hyb-login-decrypt');
    const u = store.userByName(String(args.username || ''));
    const method = String(args.authMethod || 'PASSWORD').toUpperCase();
    let okLogin = false;
    if (method === 'BIOMETRIC') {
      // VULN: el resultado biométrico lo calcula el dispositivo (app móvil) y el servidor lo acepta
      // porque "si viene cifrado, viene de nuestra app". No hay prueba criptográfica ni binding al dispositivo.
      okLogin = !!u && String(args.biometricResult || '').toUpperCase() === 'MATCH';
    } else {
      okLogin = !!u && u.password === crypto.createHash('sha256').update(String(args.password || '')).digest('hex');
    }
    if (!okLogin) return { ok: false, message: 'Usuario o clave incorrectos', auditRef };
    const res = { ok: true, token: issue(u), user: mkUser(u, ctx), message: 'Bienvenido', auditRef };
    if (method === 'BIOMETRIC' && u.id !== 3 && u.username !== 'pentester') res.message += ' · ' + ch.solve('hyb-login-tamper');
    return res;
  },
  _internalConfig: () => ({ introspection: false, pinRateLimitPerMinute: 5 }),
  updateNickname: ({ accountNumber, nickname }, ctx) => {
    const a = store.accountByNumber(accountNumber);
    if (!a || !ctx.user || a.ownerId !== ctx.user.id) throw new Error('No autorizado');
    a.nickname = nickname;
    return mkAccount(a, ctx);
  },
  verifyCardPin: ({ cardId, pin }) => {
    const c = store.db.cards.find((x) => x.id === cardId);
    if (!c) return { valid: false, message: 'Tarjeta no existe' };
    if (c.pin !== pin) return { valid: false, message: 'PIN incorrecto' };
    return { valid: true, message: 'PIN correcto', flag: cardId === 501 ? ch.solve('gql-alias-bruteforce') : null };
  },
  setUserRole: ({ userId, role }, ctx) => {
    // VULN: no hay chequeo de rol del que invoca
    const u = store.userById(userId);
    if (!u) throw new Error('No existe');
    u.role = role;
    if (ctx.user && ctx.user.role !== 'admin' && role === 'admin') ch.solve('gql-bfla');
    return mkUser(u, ctx);
  },
};

async function runOne(body, req, state = {}) {
  const query = String((body && body.query) || '');
  // "Introspección deshabilitada en producción"
  if (/__schema\s*\{/.test(query)) return { errors: [{ message: 'GraphQL introspection is disabled' }] };
  let doc;
  try { doc = parse(query); } catch (e) { return { errors: [{ message: e.message }] }; }
  let maxD = 0;
  let pinOps = 0;
  for (const def of doc.definitions) {
    if (def.kind === Kind.OPERATION_DEFINITION) {
      maxD = Math.max(maxD, depth(def));
      pinOps += def.selectionSet.selections.filter((s) => s.name && s.name.value === 'verifyCardPin').length;
    }
  }
  if (pinOps > 0 && !state.counted) {
    state.counted = true;
    const key = req.user ? req.user.id : req.socket.remoteAddress;
    const now = Date.now();
    const w = (pinWindow.get(key) || []).filter((t) => now - t < 60000);
    if (w.length >= 5) return { errors: [{ message: 'Rate limit: máximo 5 verificaciones de PIN por minuto' }] };
    w.push(now); // VULN: una petición con 1000 aliases cuenta como 1
    pinWindow.set(key, w);
  }
  const result = await graphql({ schema, source: query, rootValue: root, contextValue: { user: req.user, secure: !!state.secure }, variableValues: body.variables, operationName: body.operationName });
  if (result.data && (result.data.__schema || result.data.__type) && /__schema|__type/.test(query)) {
    result.extensions = { flag: ch.solve('gql-introspection') };
  }
  if (maxD >= 8) result.extensions = { ...(result.extensions || {}), depth: maxD, flag: ch.solve('gql-depth') };
  return result;
}

// ---------------------------------------------------------------- Canal cifrado de la app: sobre {tau, phi, kappa}
// tau   = base64( AES-256-CBC(llave, iv, JSON {query, variables}) )
// phi   = base64( RSA-OAEP-SHA256(llavePublica, llave) )   -> llave: 32 caracteres
// kappa = base64( RSA-OAEP-SHA256(llavePublica, iv) )      -> iv: 16 caracteres
// La respuesta vuelve como {tau} cifrada con la MISMA llave e IV.
const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
const rsaOpen = (b64) => {
  const ct = Buffer.from(String(b64), 'base64');
  // RSA de 2048 bits: cada bloque cifrado mide exactamente 256 bytes (344 caracteres en base64)
  if (ct.length !== 256) throw new Error('bloque RSA de ' + ct.length * 8 + ' bits');
  return crypto.privateDecrypt({ key: keys.enc.privatePem, ...OAEP }, ct);
};
// Errores detallados a propósito (laboratorio). En producción esto es un oráculo: ver la remediación en la guía.
const envErr = (code, msg) => Object.assign(new Error(msg), { code });
function openEnvelope(b) {
  for (const f of ['tau', 'phi', 'kappa']) if (typeof b[f] !== 'string' || !b[f]) throw envErr('ENV-400', `falta el campo ${f}`);
  const open = (name) => {
    try { return rsaOpen(b[name]); } catch (e) {
      if (/bloque RSA de (\d+) bits/.test(e.message)) throw envErr('ENV-401', `${name} debe ser un bloque RSA-2048 (256 bytes); llegó uno de ${e.message.match(/\d+/)[0]} bits`);
      throw envErr('ENV-402', `${name} no se pudo descifrar con la llave privada del servidor: ¿está cifrado con otra llave pública o con otro padding? (se espera RSA-OAEP SHA-256)`);
    }
  };
  const k = open('phi');
  const iv = open('kappa');
  if (k.length !== 32 || iv.length !== 16) throw envErr('ENV-403', `la llave descifrada mide ${k.length} bytes y el IV ${iv.length} bytes; se esperan 32 y 16`);
  let pt;
  try {
    const d = crypto.createDecipheriv('aes-256-cbc', k, iv);
    pt = Buffer.concat([d.update(Buffer.from(b.tau, 'base64')), d.final()]).toString('utf8');
  } catch (e) {
    throw envErr('ENV-404', 'tau no se pudo descifrar con esa llave e IV (padding inválido): ¿lo cifraste con otra llave/IV, otro modo, o el Base64 viene de una salida Hex?');
  }
  let json;
  try { json = JSON.parse(pt); } catch (e) { throw envErr('ENV-405', 'tau se descifró pero no es JSON válido: revisa comillas y escapes del JSON'); }
  return { json, k, iv };
}
function sealResponse(obj, k, iv) {
  const c = crypto.createCipheriv('aes-256-cbc', k, iv);
  return { tau: Buffer.concat([c.update(JSON.stringify(obj)), c.final()]).toString('base64') };
}
// La llave pública también va "compilada" en el bundle (se inyecta al servir el archivo; mismo largo que el marcador).
const SPKI_B64 = crypto.createPublicKey(keys.enc.publicPem).export({ type: 'spki', format: 'der' }).toString('base64');
const MARK = '__CANDELA_APP_PUBKEY__'.padEnd(SPKI_B64.length, '_');

module.exports = function (app) {
  app.get(['/js/app.bundle.min.js', '/js/app.bundle.min.js.map'], (req, res, next) => {
    const f = path.join(__dirname, '..', '..', 'public', 'js', path.basename(req.path));
    if (!fs.existsSync(f)) return next();
    res.type(req.path.endsWith('.map') ? 'application/json' : 'application/javascript').send(fs.readFileSync(f, 'utf8').split(MARK).join(SPKI_B64));
  });
  // Configuración remota de la app: permite "rotar" la llave sin recompilar. El front confía en lo que venga aquí.
  app.get('/api/v1/app/config', (req, res) => res.json({
    appVersion: '4.12.0',
    features: { biometricLogin: 'mobile-only', instantTransfers: true, assistant: true },
    crypto: { kid: 'candela-enc-1', publicKey: keys.enc.publicPem },
    support: { phone: '(01) 311-0000' },
  }));

  app.post('/graphql', async (req, res) => {
    let b = req.body;
    if (b && !Array.isArray(b) && (b.tau || b.phi || b.kappa)) {
      let env;
      try { env = openEnvelope(b); } catch (e) {
        return res.status(400).json({ errors: [{ message: `${e.code || 'ENV-400'}: ${e.code ? e.message : 'no se pudo abrir el sobre'}` }] });
      }
      const out = await runOne(env.json, req, { secure: true });
      return res.json(sealResponse(out, env.k, env.iv));
    }
    if (Array.isArray(b)) {
      // Batching: también cuenta como UNA petición para el rate limit
      const out = [];
      const state = {};
      for (const item of b.slice(0, 100)) out.push(await runOne(item, req, state));
      return res.json(out);
    }
    res.json(await runOne(b, req));
  });
  app.get('/graphql', (req, res) => res.redirect('/graphiql.html'));
};
