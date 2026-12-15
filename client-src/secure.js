// Capa de cifrado híbrido de Candela (RSA-OAEP-256 + AES-256-CBC) y JWE (RSA-OAEP-256 + A256GCM).
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64u = (buf) => b64(buf).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
const unb64u = (s) => unb64(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
const pemToDer = (pem) => unb64(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')).buffer;
const derToPem = (der) => '-----BEGIN PUBLIC KEY-----\n' + b64(der).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----\n';
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };

export class CandelaSecure {
  async init() {
    // 1) Handshake: obtenemos la llave pública del servidor (¡sin pinning!)
    const hs = await fetch('/api/secure/handshake').then((r) => r.json());
    this.keyId = hs.keyId;
    this.serverKey = await crypto.subtle.importKey('spki', pemToDer(hs.publicKey), RSA, false, ['encrypt']);
    // 2) Llaves del dispositivo para recibir respuestas cifradas
    this.device = await crypto.subtle.generateKey({ ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
    this.devicePub = btoa(derToPem(await crypto.subtle.exportKey('spki', this.device.publicKey)));
  }

  async encrypt(obj) {
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const aes = await crypto.subtle.importKey('raw', rawKey, 'AES-CBC', false, ['encrypt']);
    const data = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aes, enc.encode(JSON.stringify(obj)));
    const xKey = await crypto.subtle.encrypt(RSA, this.serverKey, rawKey);
    return { xKey: b64(xKey), xIv: b64(iv), data: b64(data) };
  }

  async decrypt(xKey, xIv, data) {
    const rawKey = await crypto.subtle.decrypt(RSA, this.device.privateKey, unb64(xKey));
    const aes = await crypto.subtle.importKey('raw', rawKey, 'AES-CBC', false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: unb64(xIv) }, aes, unb64(data));
    return JSON.parse(dec.decode(pt));
  }

  async request(method, url, obj) {
    const e = await this.encrypt(obj);
    const headers = { 'x-client-pubkey': this.devicePub };
    const token = localStorage.getItem('candela_token');
    if (token) headers.Authorization = 'Bearer ' + token;
    let r;
    if (method === 'GET') {
      // Variante en query params (estados de cuenta, perfil)
      const q = new URLSearchParams({ data: e.data, 'x-key': e.xKey, 'x-iv': e.xIv });
      r = await fetch(url + '?' + q, { headers });
    } else {
      headers['Content-Type'] = 'application/json';
      headers['x-key'] = e.xKey;
      headers['x-iv'] = e.xIv;
      r = await fetch(url, { method, headers, body: JSON.stringify({ data: e.data }) });
    }
    const body = await r.json();
    if (!body.data) throw Object.assign(new Error(body.error || 'Error'), { data: body });
    const out = await this.decrypt(r.headers.get('x-key'), r.headers.get('x-iv'), body.data);
    if (!r.ok) throw Object.assign(new Error(out.error || 'Error'), { data: out });
    return out;
  }
}

// ----------------------------------------------------------------------------- JWE compact
async function jweEncrypt(payload, serverJwk, protectedExtra) {
  const pub = await crypto.subtle.importKey('jwk', { kty: serverJwk.kty, n: serverJwk.n, e: serverJwk.e }, RSA, false, ['encrypt']);
  const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM', ...protectedExtra };
  const ph = b64u(enc.encode(JSON.stringify(header)));
  const cek = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ctTag = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(ph) }, aes, enc.encode(JSON.stringify(payload))));
  const ek = await crypto.subtle.encrypt(RSA, pub, cek);
  return [ph, b64u(ek), b64u(iv), b64u(ctTag.slice(0, -16)), b64u(ctTag.slice(-16))].join('.');
}
async function jweDecrypt(jwe, privateKey) {
  const [ph, ek, iv, ct, tag] = jwe.split('.');
  const cek = await crypto.subtle.decrypt(RSA, privateKey, unb64u(ek));
  const aes = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['decrypt']);
  const full = new Uint8Array([...unb64u(ct), ...unb64u(tag)]);
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv), additionalData: enc.encode(ph) }, aes, full)));
}

// Estado de cuenta protegido: la petición viaja como JWE en el query param ?jwe=
export async function jweStatement(userId) {
  const jwks = await fetch('/.well-known/jwks.json').then((r) => r.json());
  const serverEnc = jwks.keys.find((k) => k.use === 'enc');
  const device = await crypto.subtle.generateKey({ ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['encrypt', 'decrypt']);
  const jwk = await crypto.subtle.exportKey('jwk', device.publicKey);
  const jwe = await jweEncrypt({ sub: userId, scope: 'statement', iat: Math.floor(Date.now() / 1000) }, serverEnc, { kid: serverEnc.kid, jwk: { kty: jwk.kty, n: jwk.n, e: jwk.e, kid: 'device-' + Date.now() } });
  const r = await fetch('/api/secure/jwe/statement?jwe=' + encodeURIComponent(jwe)).then((x) => x.json());
  if (!r.jwe) throw new Error(r.error || 'Error');
  return jweDecrypt(r.jwe, device.privateKey);
}

// ----------------------------------------------------------------------------- Canal cifrado de la app (login)
// Sobre {tau, phi, kappa} hacia /graphql:
//   tau   = AES(llave, iv, JSON {query, variables})
//   phi   = RSA-OAEP(llavePublica, llave)
//   kappa = RSA-OAEP(llavePublica, iv)
// Llave pública compilada (respaldo). Normalmente se usa la que llega en /api/v1/app/config, que permite rotarla.
const APP_PUBKEY = '__CANDELA_APP_PUBKEY____________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________________';
// Métodos de autenticación: la web usa PASSWORD. La app móvil valida la huella en el dispositivo y envía
// { authMethod: 'BIOMETRIC', biometricResult: 'MATCH' } (sin clave).
export const AUTH_METHODS = { WEB: 'PASSWORD', MOBILE: 'BIOMETRIC' };
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const rndStr = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => ALNUM[b % ALNUM.length]).join('');

export class AppChannel {
  async init() {
    let pem = null;
    try {
      const cfg = await fetch('/api/v1/app/config').then((r) => r.json());
      pem = cfg && cfg.crypto && cfg.crypto.publicKey;
    } catch { /* sin config: se usa la llave compilada */ }
    const der = pem ? pemToDer(pem) : unb64(APP_PUBKEY).buffer;
    this.pub = await crypto.subtle.importKey('spki', der, RSA, false, ['encrypt']);
    // Política del banco: solo llaves RSA de 2048 bits (exponente 65537)
    if (this.pub.algorithm.modulusLength !== 2048) throw new Error('Llave de cifrado inválida: se requiere RSA de 2048 bits');
    // Llave AES e IV de la sesión: se generan una vez y se reutilizan mientras la pestaña esté abierta
    let s = null;
    try { s = JSON.parse(sessionStorage.getItem('cdl_s')); } catch { s = null; }
    if (!s || !s.k || !s.v) { s = { k: rndStr(32), v: rndStr(16) }; sessionStorage.setItem('cdl_s', JSON.stringify(s)); }
    this.s = s;
  }

  async aes(usage) {
    return crypto.subtle.importKey('raw', enc.encode(this.s.k), 'AES-CBC', false, [usage]);
  }

  async seal(obj) {
    const iv = enc.encode(this.s.v);
    const tau = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, await this.aes('encrypt'), enc.encode(JSON.stringify(obj)));
    const phi = await crypto.subtle.encrypt(RSA, this.pub, enc.encode(this.s.k));
    const kappa = await crypto.subtle.encrypt(RSA, this.pub, iv);
    return { tau: b64(tau), phi: b64(phi), kappa: b64(kappa) };
  }

  async open(tau) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: enc.encode(this.s.v) }, await this.aes('decrypt'), unb64(tau));
    return JSON.parse(dec.decode(pt));
  }

  async graphql(query, variables) {
    const headers = { 'Content-Type': 'application/json' };
    const token = localStorage.getItem('candela_token');
    if (token) headers.Authorization = 'Bearer ' + token;
    const r = await fetch('/graphql', { method: 'POST', headers, body: JSON.stringify(await this.seal({ query, variables })) });
    const j = await r.json();
    if (!j.tau) throw new Error((j.errors && j.errors[0] && j.errors[0].message) || 'No se pudo conectar con el banco');
    return this.open(j.tau);
  }
}
