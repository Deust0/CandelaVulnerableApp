// API GraphQL de Candela: introspección "bloqueada", BOLA, brute force con aliases/batching, BFLA y profundidad.
const { buildSchema, graphql, parse, Kind } = require('graphql');
const store = require('../lib/db');
const ch = require('../lib/challenges');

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
    updateNickname(accountNumber: String!, nickname: String!): Account
    verifyCardPin(cardId: Int!, pin: String!): PinResult
    "Solo backoffice. No expuesto en la app."
    setUserRole(userId: Int!, role: String!): User
  }
  type User { id: Int, username: String, fullName: String, role: String, kycStatus: String, accounts: [Account] }
  type Account { number: String, type: String, currency: String, balance: Float, nickname: String, privateNotes: String, owner: User }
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
  const result = await graphql({ schema, source: query, rootValue: root, contextValue: { user: req.user }, variableValues: body.variables, operationName: body.operationName });
  if (result.data && (result.data.__schema || result.data.__type) && /__schema|__type/.test(query)) {
    result.extensions = { flag: ch.solve('gql-introspection') };
  }
  if (maxD >= 8) result.extensions = { ...(result.extensions || {}), depth: maxD, flag: ch.solve('gql-depth') };
  return result;
}

module.exports = function (app) {
  app.post('/graphql', async (req, res) => {
    const b = req.body;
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
