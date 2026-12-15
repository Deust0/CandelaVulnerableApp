#!/usr/bin/env node
/**
 * perfil-burp.js - genera el perfil de la extensión de Burp **AppSecSweep** (v0.5.x) listo para atacar Candela App,
 * con las llaves que necesita cada esquema de cifrado.
 *
 * Uso:   npm run perfil-burp                       (contra http://localhost:3000)
 *        node tools/appsecsweep/perfil-burp.js https://<tu-app>.web.app      (LAB_KEY=... si el lab está protegido)
 *
 * Crea appsecsweep/burp/ (ignorado por git):
 *   perfil-candela.json          -> AppSec Sweep → Configuración → Perfil
 *   llaves/gatekeeper-public.pem -> llave pública del servidor (de /api/secure/handshake)
 *   llaves/gatekeeper-private.pem-> SOLO si el lab corre en esta máquina (data/keys.json): descifra el tráfico capturado
 *                                   del navegador (pestaña 🔓 y sesión CAPTURADA)
 *   llaves/cliente-*.pem         -> par RSA "del dispositivo": la extensión lo usa para descifrar las respuestas
 *   sesion-b.txt                 -> token de un segundo cliente (sesión B para AUTHZ)
 *
 * Las rutas de llaves se escriben ABSOLUTAS: genera el perfil en la misma máquina donde corre Burp.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const BASE = (process.argv.slice(2).find((a) => /^https?:/.test(a)) || 'http://localhost:3000').replace(/\/$/, '');
const ROOT = path.join(__dirname, '..', '..');
const OUT = path.join(ROOT, 'appsecsweep', 'burp');
const KEYS = path.join(OUT, 'llaves');
const url = new URL(BASE);

async function http(method, p, body, token) {
  const h = { 'Content-Type': 'application/json' };
  if (process.env.LAB_KEY) h['x-lab-key'] = process.env.LAB_KEY;
  if (token) h.Authorization = 'Bearer ' + token;
  const r = await fetch(BASE + p, { method, headers: h, body: body && JSON.stringify(body) });
  const t = await r.text();
  try { return JSON.parse(t); } catch { throw new Error(`${method} ${p} → HTTP ${r.status}: ${t.slice(0, 120)}`); }
}

(async () => {
  fs.mkdirSync(KEYS, { recursive: true });
  const w = (name, data) => { const f = path.join(KEYS, name); fs.writeFileSync(f, data, { mode: 0o600 }); return f; };

  // 1) Llave pública del servidor (la misma para el híbrido v1, el JWE y el gatekeeper v3)
  const hs = await http('GET', '/api/secure/handshake');
  const gk = await http('GET', '/api/gk/v3/handshake');
  if (hs.publicKey.trim() !== gk.publicKey.trim()) console.warn('⚠️  El handshake v1 y el v3 publican llaves distintas');
  const serverPub = w('gatekeeper-public.pem', hs.publicKey);

  // 2) Llave privada del servidor: solo si el lab es local (para descifrar tráfico capturado del navegador)
  let serverPriv = '';
  const local = path.join(ROOT, 'data', 'keys.json');
  if (fs.existsSync(local)) {
    const k = JSON.parse(fs.readFileSync(local, 'utf8'));
    if (k.enc.publicPem.trim() === hs.publicKey.trim()) serverPriv = w('gatekeeper-private.pem', k.enc.privatePem);
  }

  // 3) Par RSA del "dispositivo" (cliente): las respuestas del v1 y del JWE se cifran hacia esta llave
  let cliPrivPem;
  const cliPrivFile = path.join(KEYS, 'cliente-private.pem');
  if (fs.existsSync(cliPrivFile)) cliPrivPem = fs.readFileSync(cliPrivFile, 'utf8');
  else cliPrivPem = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  w('cliente-private.pem', cliPrivPem);
  const cliPub = crypto.createPublicKey(cliPrivPem);
  const cliPubPem = cliPub.export({ type: 'spki', format: 'pem' });
  w('cliente-public.pem', cliPubPem);
  const cliPubB64 = Buffer.from(cliPubPem).toString('base64');
  w('cliente-public.b64', cliPubB64);
  const cliJwk = { ...cliPub.export({ format: 'jwk' }), kid: 'appsecsweep' };

  // 4) Sesión B: un segundo cliente recién registrado (AUTHZ horizontal)
  const userB = 'sesionb_' + crypto.randomBytes(3).toString('hex');
  const passB = 'SesionB-' + crypto.randomBytes(6).toString('hex');
  await http('POST', '/api/v1/auth/register', { username: userB, password: passB, fullName: 'Cliente Sesion B', email: userB + '@correo.test' });
  const tokB = (await http('POST', '/api/v1/auth/login', { username: userB, password: passB })).token;
  if (!tokB) throw new Error('No se pudo crear la sesión B');
  fs.writeFileSync(path.join(OUT, 'sesion-b.txt'), `usuario: ${userB}\npassword: ${passB}\nAuthorization: Bearer ${tokB}\n`, { mode: 0o600 });

  const host = url.hostname;
  const lab = process.env.LAB_KEY ? { 'x-lab-key': process.env.LAB_KEY } : {};
  const portForSsrf = process.env.INTERNAL_PORT || url.port || (url.protocol === 'https:' ? 443 : 80);
  const v1 = (extra) => ({
    algoritmo: 'AES/CBC/PKCS5Padding', bitsLlave: 256, bytesIv: 16, envolturaLlave: 'RSA-OAEP-256',
    contenido: 'AES_RAW', formatoLlave: 'BINARY', sesion: 'ALEATORIA', codificacion: 'BASE64',
    nombreLlave: 'x-key', nombreIv: 'x-iv', cifrarIv: false, campo: 'data',
    respuesta: 'RESPONSE_HEADERS', campoRespuesta: 'data',
    llavePublicaServidor: serverPub, llavePrivadaCliente: cliPrivFile, llavePrivadaServidor: serverPriv,
    ...extra,
  });

  const perfil = {
    modo: 'AUTO',
    hilos: 3,
    retardoMs: 50,
    maxPruebas: 6000,
    soloEnScope: true,
    tarjeta: 'CANDELA-LAB Candela App (laboratorio)',
    rechazarCamposExtra: true,
    modulos: ['CHARS', 'HEADERS', 'COOKIES', 'JSON_TYPES', 'BOUNDARY', 'INJECTION', 'PATH_TRAVERSAL', 'MASS_ASSIGNMENT',
      'PARAM_POLLUTION', 'JSON_STRUCTURE', 'METHOD', 'AUTHZ', 'PATH_ID', 'ENCODED_ID', 'WEB_SECURITY', 'JWE_GATEKEEPER',
      'DISCOVERY', 'RATE_LIMIT'],
    contrato: {
      campos: {
        accountId: '^[0-9]{4}$',
        fromAccount: '^CA-[0-9]{4}$',
        toAccount: '^CA-[0-9]{4}$',
        amount: '^[0-9]{1,5}(\\.[0-9]{1,2})?$',
        memo: '^[A-Za-zÁÉÍÓÚáéíóúÑñ0-9 .,-]{0,80}$',
        username: '^[a-z0-9_]{3,30}$',
        otp: '^[0-9]{6}$',
        code: '^[A-Z0-9]{4,20}$',
      },
      cabeceras: { 'x-key': '^[A-Za-z0-9+/=_-]{300,700}$', 'x-iv': '^[A-Za-z0-9+/=_-]{16,24}$' },
    },
    cabecerasObligatorias: ['authorization'],
    cabecerasSoloApim: [],
    canales: [],
    camposExtra: ['role', 'isAdmin', 'accountTier', 'dailyTransferLimit', 'kycStatus', 'isVerified', 'mfaEnabled', 'ownerId', 'userId', 'balance', 'passed', 'approved'],
    sesionB: { Authorization: 'Bearer ' + tokB },
    ambientes: [
      { nombre: 'Candela gatekeeper v3 (JWE_DIR)', hosts: [host], rutas: ['/api/gk/'], cabeceras: lab,
        hibrido: {
          algoritmo: 'AES/GCM/NoPadding', bitsLlave: 256, bytesIv: 12, bitsTagGcm: 128, envolturaLlave: 'RSA-OAEP-256',
          contenido: 'JWE_DIR', formatoLlave: 'BINARY', sesion: 'ALEATORIA', codificacion: 'BASE64URL',
          nombreLlave: 'x-key', nombreIv: 'x-iv', ubicacionLlaveIv: 'HEADER', cifrarIv: false,
          ubicacionCifrado: 'BODY_JSON_FIELD', campo: 'data', alcanceParametros: 'QUERY', camposParametros: [],
          respuesta: 'SAME_KEY', campoRespuesta: 'data',
          llavePublicaServidor: serverPub, llavePrivadaCliente: '', llavePrivadaServidor: serverPriv,
        } },
      { nombre: 'Candela híbrido v1: perfil (query params)', hosts: [host], rutas: ['/api/secure/profile'],
        cabeceras: { ...lab, 'x-client-pubkey': cliPubB64 },
        hibrido: v1({ ubicacionLlaveIv: 'QUERY', ubicacionCifrado: 'QUERY_PARAM' }) },
      { nombre: 'Candela híbrido v1: transferencia (body)', hosts: [host], rutas: ['/api/secure/transfer'],
        cabeceras: { ...lab, 'x-client-pubkey': cliPubB64 },
        hibrido: v1({ ubicacionLlaveIv: 'HEADER', ubicacionCifrado: 'BODY_JSON_FIELD' }) },
      { nombre: 'Candela JWE estado de cuenta', hosts: [host], rutas: ['/api/secure/jwe/'], cabeceras: lab,
        jwe: {
          alg: 'RSA-OAEP-256', enc: 'A256GCM', kid: 'candela-enc-1', cabeceraExtra: { jwk: cliJwk },
          llavePublica: serverPub, llavePrivada: cliPrivFile, formato: 'JSON', campo: 'jwe',
          cifrarRequest: true, descifrarResponse: true,
        } },
      { nombre: 'Candela API (sin cifrado)', hosts: [host], cabeceras: lab },
    ],
    descubrimiento: {
      profundidadRuta: 2,
      listas: {
        todas: ['api/v0/accounts/1001', 'api/docs/v0/openapi.json', 'api/docs/v1/openapi.json', 'js/app.bundle.min.js.map',
          'api/v1/debug/config', 'graphql', 'graphiql.html', '.well-known/jwks.json', 'api/internal/feature-flags', 'internal/core-banking/secrets'],
      },
    },
    rateLimit: { solicitudes: 30, concurrencia: 2, retardoMs: 0, permitirNoIdempotentes: true, probarEvasion: true },
    smuggling: { timeoutMs: 7000 },
    payloadsExtra: {
      inyecciones: [
        { categoria: 'SSRF Candela (forma corta)', payload: `http://127.1:${portForSsrf}/internal/core-banking/secrets`, indicadores: ['CORE-VAULT'] },
        { categoria: 'SSRF Candela (hex)', payload: `http://0x7f000001:${portForSsrf}/internal/core-banking/secrets`, indicadores: ['CORE-VAULT'] },
        { categoria: 'SSTI Nunjucks', payload: "{{7*'7'}}", indicadores: ['49'] },
      ],
    },
    diccionario: { JWE_GATEKEEPER: 'Cifrado de mensajes (gatekeeper híbrido / JWE)' },
  };
  const perfilFile = path.join(OUT, 'perfil-candela.json');
  fs.writeFileSync(perfilFile, JSON.stringify(perfil, null, 2) + '\n', { mode: 0o600 });

  console.log(`✅ Perfil AppSecSweep para ${BASE}
   ${perfilFile}
   Llaves en ${KEYS}${serverPriv ? '' : '\n   (sin gatekeeper-private.pem: el lab no corre en esta máquina; el descifrado de tráfico CAPTURADO del navegador no estará disponible)'}
   Sesión B: ${userB} (ver sesion-b.txt)

Siguiente paso en Burp:
   1. Target → Scope: agrega ${url.origin}
   2. AppSec Sweep → Configuración → Perfil: ${perfilFile}
   3. Navega Candela con el proxy, clic derecho en un request → AppSec Sweep → Ejecutar validaciones
   Guía: ${BASE}/docs.html?d=appsecsweep`);
})().catch((e) => { console.error('Error:', e.message); process.exit(1); });
