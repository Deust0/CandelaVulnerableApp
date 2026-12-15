// Implementación mínima (y DELIBERADAMENTE vulnerable) de JWS / JWE y del cifrado híbrido x-key/x-iv.
const crypto = require('crypto');
const path = require('path');
const keys = require('./keys');
const fakefs = require('./fakefs');

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(String(s), 'base64url');
const jparse = (s) => JSON.parse(unb64u(s).toString('utf8'));

// ---------------------------------------------------------------- JWS
function sign(payload, { alg = 'RS256', key = keys.jwt.privatePem, kid = 'candela-main', expiresIn = 3600 * 8, extraHeader = {} } = {}) {
  const header = { alg, typ: 'JWT', kid, ...extraHeader };
  if (!kid) delete header.kid;
  const now = Math.floor(Date.now() / 1000);
  const body = { iat: now, exp: now + expiresIn, ...payload };
  const input = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(body));
  let sig;
  if (alg === 'RS256') sig = crypto.sign('sha256', Buffer.from(input), key);
  else if (alg === 'HS256') sig = crypto.createHmac('sha256', key).update(input).digest();
  else sig = Buffer.alloc(0);
  return input + '.' + b64u(sig);
}

const hmacOk = (input, sig, secret) => {
  const exp = crypto.createHmac('sha256', secret).update(input).digest();
  const got = unb64u(sig);
  return got.length === exp.length && crypto.timingSafeEqual(got, exp);
};

/**
 * Verificación VULNERABLE de los tokens de sesión de Candela.
 * Devuelve { header, payload, via } donde via indica qué rama aceptó el token.
 */
async function verify(token, { selfOrigins = [] } = {}) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('Token malformado');
  const [h, p, s] = parts;
  const header = jparse(h);
  const payload = jparse(p);
  const input = h + '.' + p;
  const alg = String(header.alg || '');

  if (payload.exp && payload.exp < Date.now() / 1000) throw new Error('Token expirado');

  // VULN (jwt-none): la lista negra compara en minúsculas exactas
  if (alg === 'none') throw new Error('Algoritmo "none" no permitido');
  if (alg.toLowerCase() === 'none') return { header, payload, via: 'none' };

  // VULN (jwt-jku): se confía en jku si apunta al "mismo host" (pero la app permite subir archivos)
  if (header.jku) {
    const url = String(header.jku);
    if (!selfOrigins.some((o) => url.startsWith(o + '/'))) throw new Error('jku no permitido: solo se aceptan JWKS del mismo origen');
    const res = await fetch(url);
    const jwks = await res.json();
    const jwk = (jwks.keys || []).find((k) => !header.kid || k.kid === header.kid);
    if (!jwk) throw new Error('kid no encontrado en jku');
    const pub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    if (!crypto.verify('sha256', Buffer.from(input), pub, unb64u(s))) throw new Error('Firma inválida (jku)');
    return { header, payload, via: 'jku' };
  }

  // VULN (jwt-kid-traversal): kid se usa como ruta de archivo para llaves HMAC de partners
  if (header.kid && header.kid !== 'candela-main') {
    const keyPath = path.posix.join('/app/keys', String(header.kid));
    const secret = fakefs.read(keyPath);
    if (alg !== 'HS256') throw new Error('Las llaves de partner solo soportan HS256');
    if (!hmacOk(input, s, secret)) throw new Error('Firma inválida (kid)');
    return { header, payload, via: header.kid.includes('..') ? 'kid-traversal' : 'kid' };
  }

  // VULN (jwt-key-confusion): el algoritmo se toma del header y se usa "la llave" (pública) para ambos
  const key = keys.jwt.publicPem;
  if (alg === 'RS256') {
    if (!crypto.verify('sha256', Buffer.from(input), key, unb64u(s))) throw new Error('Firma inválida');
    return { header, payload, via: 'rs256' };
  }
  if (alg === 'HS256') {
    if (!hmacOk(input, s, key)) throw new Error('Firma inválida');
    return { header, payload, via: 'hs256-confusion' };
  }
  throw new Error('Algoritmo no soportado: ' + alg);
}

// ---------------------------------------------------------------- JWE (RSA-OAEP-256 + A256GCM)
function jweEncrypt(plaintext, publicKey, extraHeader = {}) {
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM', ...extraHeader };
  const ph = b64u(JSON.stringify(header));
  const cek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const ek = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, cek);
  const c = crypto.createCipheriv('aes-256-gcm', cek, iv);
  c.setAAD(Buffer.from(ph));
  const ct = Buffer.concat([c.update(Buffer.from(plaintext)), c.final()]);
  return [ph, b64u(ek), b64u(iv), b64u(ct), b64u(c.getAuthTag())].join('.');
}

function jweDecrypt(jwe, privateKey = keys.enc.privatePem) {
  const [ph, ek, iv, ct, tag] = String(jwe).split('.');
  if (tag === undefined) throw new Error('JWE malformado (se esperan 5 partes)');
  const header = jparse(ph);
  if (header.alg !== 'RSA-OAEP-256' || header.enc !== 'A256GCM') throw new Error('alg/enc no soportados');
  const cek = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, unb64u(ek));
  const d = crypto.createDecipheriv('aes-256-gcm', cek, unb64u(iv));
  d.setAAD(Buffer.from(ph));
  d.setAuthTag(unb64u(tag));
  const pt = Buffer.concat([d.update(unb64u(ct)), d.final()]).toString('utf8');
  return { header, plaintext: pt };
}

// ---------------------------------------------------------------- Cifrado híbrido x-key / x-iv
// x-key = base64( RSA-OAEP-SHA256(llavePublicaDestino, aesKey[32]) )
// x-iv  = base64( iv[16] )
// data  = base64( AES-256-CBC(aesKey, iv, JSON) )
function hybridDecrypt({ xKey, xIv, data }) {
  if (!xKey || !xIv || !data) throw new Error('Faltan x-key, x-iv o data');
  const aesKey = crypto.privateDecrypt({ key: keys.enc.privatePem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(xKey, 'base64'));
  const d = crypto.createDecipheriv('aes-256-cbc', aesKey, Buffer.from(xIv, 'base64'));
  const pt = Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
  return JSON.parse(pt);
}

function hybridEncrypt(obj, publicKeyPem) {
  const aesKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', aesKey, iv);
  const data = Buffer.concat([c.update(JSON.stringify(obj)), c.final()]).toString('base64');
  const xKey = crypto.publicEncrypt({ key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, aesKey).toString('base64');
  return { xKey, xIv: iv.toString('base64'), data };
}

module.exports = { b64u, unb64u, jparse, sign, verify, hmacOk, jweEncrypt, jweDecrypt, hybridDecrypt, hybridEncrypt };
