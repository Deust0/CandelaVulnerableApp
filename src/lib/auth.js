const jose = require('./jose');
const store = require('./db');
const ch = require('./challenges');

const PORT = () => process.env.PORT || 3000;
const selfOrigins = () => [`http://localhost:${PORT()}`, `http://127.0.0.1:${PORT()}`, process.env.PUBLIC_URL].filter(Boolean);

function issue(user, extra = {}) {
  return jose.sign({ sub: user.id, username: user.username, role: user.role, ...extra });
}

function tokenFrom(req) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) return h.slice(7);
  return req.cookies && req.cookies.candela_token;
}

async function authenticate(req, res, next) {
  req.user = null;
  const t = tokenFrom(req);
  if (!t) return next();
  try {
    const { payload, via, header } = await jose.verify(t, { selfOrigins: selfOrigins() });
    const dbUser = store.userById(payload.sub) || store.userByName(payload.username);
    if (!dbUser) throw new Error('Usuario del token no existe');
    // La app confía en el rol que viene en el token (claims) - típico en microservicios
    req.user = Object.assign(Object.create(Object.getPrototypeOf(dbUser)), dbUser, { role: payload.role || dbUser.role });
    req.tokenInfo = { via, header, payload };
    const forged = { none: 'jwt-none', 'hs256-confusion': 'jwt-key-confusion', 'kid-traversal': 'jwt-kid-traversal', jku: 'jwt-jku' }[via];
    if (forged && (payload.role === 'admin' || dbUser.role === 'admin')) req.solvedNow = ch.solve(forged);
  } catch (e) {
    req.authError = e.message;
  }
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'No autenticado', detail: req.authError || 'Falta Authorization: Bearer <token>' });
  next();
}

module.exports = { issue, authenticate, requireAuth, selfOrigins };
