// Onboarding KYC con prueba de vida (liveness) - el análisis se hace en el navegador y el servidor confía.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const { requireAuth } = require('../lib/auth');

const DOCS = path.join(__dirname, '..', '..', 'public', 'img', 'docs');
const docPhoto = (uid) => path.join(DOCS, `user-${uid}.svg`);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const nonces = new Map(); // nonce -> {uid, challenge}

module.exports = function (app) {
  app.get('/api/kyc/challenge', requireAuth, (req, res) => {
    const nonce = crypto.randomBytes(8).toString('hex');
    const challenge = ['blink', 'turn-left', 'smile'][crypto.randomInt(0, 3)];
    nonces.set(nonce, { uid: req.user.id, challenge });
    res.json({ nonce, challenge, minFrames: 3, threshold: 0.9 });
  });

  // VULN (live-identity-swap): foto del documento accesible por cualquier usuario autenticado (BOLA)
  app.get('/api/kyc/documents/:userId/photo', requireAuth, (req, res) => {
    const f = docPhoto(Number(req.params.userId));
    if (!fs.existsSync(f)) return res.status(404).json({ error: 'Sin documento' });
    res.type('image/svg+xml').send(fs.readFileSync(f));
  });

  app.post('/api/kyc/verify', requireAuth, (req, res) => {
    const { userId, nonce, frames, liveness } = req.body || {};
    // VULN: el userId viaja en el body y no se compara con la sesión
    const uid = Number(userId || req.user.id);
    const target = store.userById(uid);
    if (!target) return res.status(404).json({ error: 'Usuario no existe' });
    const n = nonces.get(nonce);
    if (!n) return res.status(400).json({ error: 'nonce inválido' });
    // (el nonce se valida pero no se invalida tras usarlo -> replay; tampoco se liga al userId del body)
    if (!Array.isArray(frames) || frames.length < 3) return res.status(400).json({ error: 'Se requieren al menos 3 frames' });
    // VULN (live-client-trust): el veredicto de liveness lo calcula el navegador
    if (!liveness || liveness.passed !== true || Number(liveness.score) < 0.9) return res.status(400).json({ status: 'REJECTED', reason: 'Prueba de vida no superada', liveness });
    // "Face match": compara el primer frame contra la foto del documento (hash del contenido)
    const doc = fs.existsSync(docPhoto(uid)) ? fs.readFileSync(docPhoto(uid)) : null;
    const frame0 = Buffer.from(String(frames[0]).replace(/^data:[^,]+,/, ''), 'base64');
    const faceMatch = doc ? sha(frame0) === sha(doc) : uid === req.user.id; // sin documento: se asume match del propio usuario
    if (!faceMatch) return res.status(400).json({ status: 'REJECTED', reason: 'El rostro no coincide con el documento' });
    target.kycStatus = 'VERIFIED';
    const r = { status: 'APPROVED', user: target.username, kycStatus: target.kycStatus, challenge: n.challenge };
    const distinct = new Set(frames.map((f) => sha(String(f)))).size;
    if (uid !== req.user.id && target.username === 'valentina') r.flag = ch.solve('live-identity-swap');
    else if (uid === req.user.id) r.flag = ch.solve('live-client-trust'); // sin liveness real en servidor: cualquier aprobación propia es un bypass en el lab
    r.analysis = { framesReceived: frames.length, distinctFrames: distinct, serverSideLivenessCheck: 'none' };
    res.json(r);
  });
};

// Genera fotos de documento "sintéticas" (SVG) para los usuarios semilla
fs.mkdirSync(DOCS, { recursive: true });
for (const [uid, name, color] of [[2, 'VALENTINA ROJAS', '#c2185b'], [4, 'MATEO QUISPE', '#1565c0']]) {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="240" height="300" viewBox="0 0 240 300"><rect width="240" height="300" fill="#f4efe6"/><circle cx="120" cy="115" r="62" fill="${color}"/><circle cx="98" cy="105" r="8" fill="#fff"/><circle cx="142" cy="105" r="8" fill="#fff"/><path d="M95 140 Q120 160 145 140" stroke="#fff" stroke-width="6" fill="none"/><rect x="40" y="200" width="160" height="70" rx="8" fill="${color}" opacity=".15"/><text x="120" y="240" font-family="Arial" font-size="15" text-anchor="middle" fill="#333">${name}</text></svg>`;
  fs.writeFileSync(docPhoto(uid), svg);
}
