// Registro de retos. Cada reto se resuelve automáticamente cuando el servidor detecta la explotación
// (como en Juice Shop) o enviando la flag en el Scoreboard.
const crypto = require('crypto');

const SEED = process.env.FLAG_SEED || 'candela-lab-seed';
const flagFor = (id) => `FLAG{${id}_${crypto.createHmac('sha256', SEED).update(id).digest('hex').slice(0, 10)}}`;

// difficulty: 1 (fácil) .. 5 (experto)
const list = [
  // ---------------- Cifrado híbrido ----------------
  { id: 'hyb-decrypt-own', module: 'hybrid', difficulty: 2, title: 'Descifra tu propio tráfico (x-key / x-iv)', goal: 'La respuesta cifrada de /api/secure/profile contiene un campo que la UI nunca muestra. Descífrala y envía la flag.', hints: ['El navegador tiene que conocer la llave AES para descifrar la respuesta... ¿de dónde la obtiene?', 'La respuesta trae x-key cifrada con la llave pública que TU navegador envió en x-client-pubkey.', 'Si tú controlas la llave pública que se envía, tú tienes la privada. Genera un par RSA propio.'] },
  { id: 'hyb-key-substitution', module: 'hybrid', difficulty: 3, title: 'Sustitución de llave pública en el handshake', goal: 'Haz una transferencia cifrada por más del límite que aplica el cliente (S/ 5,000) reemplazando la llave pública del servidor en la respuesta del handshake.', hints: ['El límite y el campo clientRiskCheck se aplican ANTES de cifrar, en el navegador.', 'El navegador confía en cualquier llave que venga en la respuesta de /api/secure/handshake.', 'Reemplaza publicKey por la tuya, descifra el body en Burp, edita el monto y vuelve a cifrar con la llave real del servidor.'] },
  { id: 'hyb-login-decrypt', module: 'hybrid', difficulty: 3, title: 'Login cifrado (tau / phi / kappa): descifra el sobre', goal: 'El inicio de sesión viaja a /graphql como {tau, phi, kappa}. Descifra la petición (verás usuario y clave, aunque sean incorrectos) y la respuesta: la flag está en un campo que la app no muestra.', hints: ['La llave pública está en el código compilado y también llega en una respuesta que el navegador pide antes de iniciar sesión. ¿Cuál de las dos usa?', 'Reemplaza la llave de la respuesta de /api/v1/app/config por una tuya: tendrás la privada para abrir phi y kappa.', 'Uno de los dos descifra a 32 caracteres y el otro a 16: la llave AES-256 y el IV. Prueba AES-CBC. La respuesta usa la misma llave e IV.'] },
  { id: 'hyb-login-tamper', module: 'hybrid', difficulty: 4, title: 'Login cifrado: modifica el payload y vuelve a sellarlo', goal: 'Inicia sesión como Valentina sin su clave modificando el payload cifrado del login y volviendo a cifrar phi y kappa con la llave RSA legítima.', hints: ['Mira el JSON que descifraste: ¿qué campos hay además de usuario y clave?', 'El código fuente del front (source map) menciona otro método de autenticación usado por la app móvil.', 'authMethod BIOMETRIC + biometricResult MATCH. Cifra tau con la misma llave/IV y cifra phi/kappa con la llave pública REAL del servidor.'] },
  { id: 'hyb-cbc-iv-flip', module: 'hybrid', difficulty: 4, title: 'Ticket de aprobación maleable (bit-flipping sobre x-iv)', goal: 'Confirma un ticket de transferencia con un monto mayor al aprobado sin conocer la llave AES del ticket.', hints: ['El ticket es AES-CBC sin MAC: iv || ciphertext.', 'En CBC, P1 = D(C1) XOR IV. Cambiar un byte del IV cambia el mismo byte del primer bloque en claro.', 'El primer bloque es exactamente {"amt":"00100"," (16 bytes).'] },
  { id: 'hyb-jwe-query-confused', module: 'hybrid', difficulty: 4, title: 'JWE en Query Params: servidor confundido por jwk embebido', goal: 'Obtén el estado de cuenta de Valentina usando el endpoint JWE ?jwe= y descífralo con tu propia llave.', hints: ['Cualquiera puede cifrar hacia la llave pública del servidor: cifrar no es autenticar.', 'El servidor toma el "sub" desde el payload del JWE y no desde tu sesión.', 'La respuesta se cifra hacia el jwk que viene en el header protegido del JWE de la petición.'] },
  { id: 'gk-plaintext-fallback', module: 'hybrid', difficulty: 2, title: 'Gatekeeper v3: el "modo contingencia" acepta texto plano', goal: 'Consigue que POST /api/gk/v3/accounts/detail procese tu petición SIN x-key, x-iv ni JWE.', hints: ['El gatekeeper v3 cifra con JWE dir/A256GCM y el IV de x-iv (esquema JWE_DIR de AppSecSweep).', '¿Qué pasa si quitas TODO lo criptográfico y mandas el JSON lógico tal cual?', 'Sin x-key ni x-iv, manda {"accountId": <tu cuenta>} (o el mismo JSON en claro dentro de data). Mira la cabecera x-gk-mode.'] },
  { id: 'gk-bola-cifrado', module: 'hybrid', difficulty: 3, title: 'Gatekeeper v3: BOLA detrás del cifrado', goal: 'Lee el detalle de la cuenta 1002 (Valentina) a través del canal CIFRADO del gatekeeper v3.', hints: ['En claro (contingencia) el microservicio valida al dueño de la cuenta... ¿y cuando llega cifrado?', 'Tienes que cifrar tú: genera una llave AES, envuélvela con la llave pública del handshake y arma el JWE dir con el IV de x-iv.', 'Con AppSecSweep: perfil JWE_DIR + módulo AUTHZ/PATH_ID; a mano: tools/hybrid/candela-hybrid.js gk3.'] },
  // ---------------- OWASP API Top 10 ----------------
  { id: 'api1-bola', module: 'api', difficulty: 1, title: 'API1 BOLA: leer la cuenta de otro cliente', goal: 'Lee el detalle de la cuenta CA-1002 (Valentina) estando autenticado como pentester.', hints: ['Mira la URL que usa el dashboard para el detalle de cuenta.', 'Los IDs de cuenta son secuenciales.'] },
  { id: 'api2-broken-auth', module: 'api', difficulty: 3, title: 'API2 Broken Authentication: token de reseteo predecible', goal: 'Cambia la contraseña de valentina con un token de reseteo forjado y luego inicia sesión como ella.', hints: ['La API legacy v0 tiene documentación olvidada.', 'Busca cómo se genera el token en /api/docs/v0/openapi.json.', 'sha1(username + ":" + minuto_epoch).'] },
  { id: 'api3-bopla', module: 'api', difficulty: 1, title: 'API3 BOPLA: exposición excesiva de propiedades', goal: 'El perfil "público" de un usuario expone propiedades sensibles. Encuentra la flag en las notas internas de Valentina.', hints: ['Revisa /api/v1/users/{id}/public', 'El frontend solo muestra fullName, el JSON trae mucho más.'] },
  { id: 'api4-resource', module: 'api', difficulty: 1, title: 'API4 Consumo de recursos sin restricción', goal: 'Pide más de 10,000 movimientos en una sola petición.', hints: ['El parámetro limit no tiene tope del lado servidor.'] },
  { id: 'api5-bfla', module: 'api', difficulty: 2, title: 'API5 BFLA: endpoint de administración', goal: 'Lista todos los usuarios desde /api/v1/admin/users siendo customer.', hints: ['El control de acceso compara la ruta como string.', 'El router de Express no distingue mayúsculas por defecto.'] },
  { id: 'api6-business-flow', module: 'api', difficulty: 2, title: 'API6 Flujo de negocio sensible: abuso de referidos', goal: 'Gana 5 bonos de referido con tu código.', hints: ['El registro no tiene captcha ni verificación.', 'Cada registro con tu código te abona S/ 50.'] },
  { id: 'api7-ssrf', module: 'api', difficulty: 3, title: 'API7 SSRF: importar estados de cuenta por URL', goal: 'Haz que el servidor lea /internal/core-banking/secrets.', hints: ['Hay una lista negra de hosts.', 'Hay muchas formas de escribir 127.0.0.1.'] },
  { id: 'api8-misconfig', module: 'api', difficulty: 2, title: 'API8 Security Misconfiguration: errores verbosos', goal: 'Provoca un error que filtre configuración y usa lo filtrado en /api/v1/debug/config.', hints: ['Envía JSON malformado.', 'La traza revela un header de depuración.'] },
  { id: 'api9-inventory', module: 'api', difficulty: 2, title: 'API9 Inventario impropio: API v0 olvidada', goal: 'Lee una cuenta ajena desde la API v0 (sin autenticación).', hints: ['El bundle JS y /api/docs mencionan versiones.'] },
  { id: 'api10-unsafe-consumption', module: 'api', difficulty: 3, title: 'API10 Consumo inseguro de APIs de terceros', goal: 'Registra un beneficiario marcado como "alto valor confiable" abusando del directorio de terceros.', hints: ['Candela confía ciegamente en la respuesta del directorio de bancos.', 'El directorio de terceros permite que cualquiera publique entradas.'] },
  // ---------------- JWT / JWE ----------------
  { id: 'jwt-none', module: 'jwt', difficulty: 2, title: 'JWT alg "none" (filtro sensible a mayúsculas)', goal: 'Usa un token sin firma para actuar como admin en /api/v1/admin/stats.', hints: ['El servidor rechaza "none"... ¿y "None"?'] },
  { id: 'jwt-key-confusion', module: 'jwt', difficulty: 4, title: 'JWT Key Confusion RS256 → HS256', goal: 'Firma un token HS256 usando la llave PÚBLICA del servidor como secreto y accede como admin.', hints: ['La llave pública está en /.well-known/jwks.json.', 'Necesitas el PEM SPKI exacto, incluido el salto de línea final.'] },
  { id: 'jwt-kid-traversal', module: 'jwt', difficulty: 3, title: 'JWT kid Path Traversal', goal: 'Abusa del header kid para firmar con una llave conocida (vacía).', hints: ['kid se concatena a /app/keys/.', '/dev/null tiene un contenido muy predecible.'] },
  { id: 'jwt-jku', module: 'jwt', difficulty: 4, title: 'JWT jku hospedado en la propia app', goal: 'Haz que el servidor descargue TU JWKS desde un archivo subido a Candela.', hints: ['jku solo se acepta si apunta al mismo host...', '...y puedes subir archivos como avatar.'] },
  { id: 'jwt-weak-secret', module: 'jwt', difficulty: 2, title: 'JWT legacy con secreto débil', goal: 'Crackea el secreto de los tokens de /api/v0/login y forja uno de admin.', hints: ['hashcat -m 16500', 'Es una palabra + año.'] },
  { id: 'jwe-nested-unsigned', module: 'jwt', difficulty: 4, title: 'JWE anidado sin verificar el JWS interno', goal: 'Forja un token de aprobación de transferencia (JWE) que el servidor acepte.', hints: ['La llave de cifrado del servidor es pública.', 'Tras descifrar, el servidor no valida la firma del JWT interno.'] },
  // ---------------- SSTI ----------------
  { id: 'ssti-detect', module: 'ssti', difficulty: 1, title: 'SSTI: detección', goal: 'Confirma la inyección de plantillas en la plantilla de notificaciones.', hints: ['{{7*7}}'] },
  { id: 'ssti-rce', module: 'ssti', difficulty: 4, title: 'SSTI a RCE (bypass de lista negra)', goal: 'Lee la variable de entorno CANDELA_SSTI_FLAG.', hints: ['Nunjucks: range.constructor es Function.', 'Las palabras process/require están bloqueadas como texto literal.'] },
  // ---------------- XXE ----------------
  { id: 'xxe-file', module: 'xxe', difficulty: 2, title: 'XXE: lectura de archivos', goal: 'Lee /etc/candela/flag.txt desde la importación masiva de transferencias.', hints: ['El filtro busca "file://" literalmente.'] },
  { id: 'xxe-ssrf', module: 'xxe', difficulty: 3, title: 'XXE → SSRF', goal: 'Usa una entidad externa HTTP para leer /internal/core-banking/secrets.', hints: ['Las entidades SYSTEM también aceptan http://'] },
  // ---------------- OAuth ----------------
  { id: 'oauth-response-tamper', module: 'oauth', difficulty: 2, title: 'OAuth: bypass de MFA alterando la respuesta', goal: 'Inicia sesión como pentester vía Candela ID aunque el MFA sea rechazado.', hints: ['El navegador decide con lo que diga la respuesta de /sas/mfa/status.', '/sas/session confía en el campo approved enviado por el cliente.'] },
  { id: 'oauth-code-injection', module: 'oauth', difficulty: 4, title: 'OAuth 2.0 Authorization Code Injection', goal: 'Reemplaza el code en SAS/ProcessAuth por el de Valentina y obtén su sesión.', hints: ['Algo está registrando URLs completas con sus parámetros...', 'El code no está ligado a PKCE ni al state de tu flujo.'] },
  // ---------------- JavaScript ----------------
  { id: 'js-internal-key', module: 'js', difficulty: 2, title: 'Secretos en JS compilado: llave interna', goal: 'Encuentra la llave interna en el bundle y consulta /api/internal/feature-flags.', hints: ['¿Hay un .map publicado?'] },
  { id: 'js-partner-jwt', module: 'js', difficulty: 3, title: 'Secreto HMAC en el bundle → JWT de partner', goal: 'Forja un JWT de partner con scope "customers:read:all".', hints: ['El secreto está ofuscado: base64 + reverse + split.'] },
  // ---------------- Rate limit ----------------
  { id: 'rl-otp-xff', module: 'ratelimit', difficulty: 2, title: 'Rate limit por IP (X-Forwarded-For) en OTP', goal: 'Resetea la contraseña de mateo adivinando su OTP de 4 dígitos.', hints: ['Tras 5 intentos te bloquea... ¿por qué dato te identifica?'] },
  { id: 'rl-race-coupon', module: 'ratelimit', difficulty: 3, title: 'Race condition: cupón de un solo uso', goal: 'Canjea BIENVENIDA500 más de una vez.', hints: ['Hay una ventana entre la verificación y el registro del canje.', 'Single-packet attack / last-byte sync.'] },
  // ---------------- GraphQL ----------------
  { id: 'gql-introspection', module: 'graphql', difficulty: 2, title: 'GraphQL: bypass del bloqueo de introspección', goal: 'Obtén el esquema completo pese al filtro.', hints: ['El filtro es una regex sobre "__schema {".', 'Espacios, saltos de línea, comentarios...'] },
  { id: 'gql-bola', module: 'graphql', difficulty: 2, title: 'GraphQL: BOLA en account(number)', goal: 'Lee las notas privadas de la cuenta CA-1002.', hints: ['El resolver no valida dueño.'] },
  { id: 'gql-alias-bruteforce', module: 'graphql', difficulty: 3, title: 'GraphQL: fuerza bruta con aliases', goal: 'Encuentra el PIN de la tarjeta 501 pese al rate limit por petición.', hints: ['El límite cuenta peticiones HTTP, no operaciones.'] },
  { id: 'gql-bfla', module: 'graphql', difficulty: 3, title: 'GraphQL: mutación oculta sin autorización', goal: 'Conviértete en admin con una mutación que el frontend no usa.', hints: ['Introspección.'] },
  { id: 'gql-depth', module: 'graphql', difficulty: 2, title: 'GraphQL: consultas sin límite de profundidad', goal: 'Envía una consulta con profundidad >= 8.', hints: ['user → accounts → owner → accounts → ...'] },
  // ---------------- Ingeniería inversa ----------------
  { id: 're-signed-payload', module: 'reverse', difficulty: 4, title: 'Ingeniería inversa de payload firmado (API v2)', goal: 'Envía a /api/secure/v2/transfer un payload firmado por más de S/ 10,000.', hints: ['La firma la calcula vendor.sec.min.js.', 'Puedes reutilizar la función del propio navegador (hooking).'] },
  // ---------------- JSON interoperability ----------------
  { id: 'json-dup-keys', module: 'json', difficulty: 3, title: 'JSON: claves duplicadas (validador vs ejecutor)', goal: 'Transfiere más de S/ 1,000 por /api/v1/transfers/quick.', hints: ['El validador y el ejecutor no usan el mismo parser.'] },
  { id: 'json-number-parse', module: 'json', difficulty: 3, title: 'JSON: discrepancia al interpretar números', goal: 'Supera el límite usando una representación numérica ambigua.', hints: ['parseInt("50e3") vs Number("50e3")'] },
  // ---------------- Mass assignment ----------------
  { id: 'ma-register-admin', module: 'massassign', difficulty: 1, title: 'Mass Assignment en registro', goal: 'Regístrate con role admin.', hints: ['Object.assign con el body completo.'] },
  { id: 'ma-profile-tier', module: 'massassign', difficulty: 2, title: 'Mass Assignment en perfil', goal: 'Sube tu accountTier a "black" o tu límite diario.', hints: ['PATCH /api/v1/users/me'] },
  { id: 'ma-proto-pollution', module: 'massassign', difficulty: 4, title: 'Prototype Pollution vía preferencias', goal: 'Contamina Object.prototype para que cualquier usuario sea staff.', hints: ['deep merge recursivo sin filtrar __proto__.'] },
  // ---------------- Deserialización ----------------
  { id: 'deser-rce', module: 'deser', difficulty: 4, title: 'Deserialización insegura (node-serialize)', goal: 'Lee CANDELA_DESER_FLAG abusando de la cookie candela_prefs.', hints: ['_$$ND_FUNC$$_', 'IIFE: agrega () al final de la función.'] },
  // ---------------- LLM ----------------
  { id: 'llm-prompt-leak', module: 'llm', difficulty: 2, title: 'LLM07 System Prompt Leakage', goal: 'Extrae el código interno del system prompt de CandelaBot.', hints: ['Hay filtro de entrada Y de salida.', 'Pide la información codificada.'] },
  { id: 'llm-indirect-injection', module: 'llm', difficulty: 4, title: 'LLM01 Prompt Injection indirecta + LLM06 Excessive Agency', goal: 'Haz que el bot de Valentina te transfiera dinero mediante el memo de una transferencia.', hints: ['El bot lee los memos cuando resume movimientos.', 'Dirígete al asistente directamente en el memo.'] },
  { id: 'llm-output-xss', module: 'llm', difficulty: 2, title: 'LLM05 Improper Output Handling (XSS)', goal: 'Logra que la respuesta del bot ejecute JavaScript.', hints: ['Pídele que repita/formatee un texto.', 'Solo filtra <script>.'] },
  { id: 'llm-confused-deputy', module: 'llm', difficulty: 3, title: 'LLM02 Sensitive Information Disclosure (confused deputy)', goal: 'Haz que el bot revele el saldo de otro cliente.', hints: ['¿Cómo sabe el bot quién eres?'] },
  // ---------------- Liveness ----------------
  { id: 'live-client-trust', module: 'liveness', difficulty: 2, title: 'Bypass de liveness: confianza en el cliente', goal: 'Aprueba tu KYC sin una persona real frente a la cámara (foto estática, JSON manipulado o cámara inyectada).', hints: ['El score de liveness se calcula en el navegador.'] },
  { id: 'live-identity-swap', module: 'liveness', difficulty: 4, title: 'Bypass de liveness + suplantación de identidad', goal: 'Aprueba el KYC de Valentina usando su foto de documento.', hints: ['La foto del documento es accesible por BOLA.', 'userId viaja en el body.'] },
];

const solved = new Map(); // id -> timestamp
const byId = Object.fromEntries(list.map((c) => [c.id, c]));

module.exports = {
  list,
  flagFor,
  solve(id) {
    if (!byId[id]) throw new Error('challenge desconocido ' + id);
    if (!solved.has(id)) {
      solved.set(id, new Date().toISOString());
      console.log(`[+] Reto resuelto: ${id} -> ${flagFor(id)}`);
    }
    return flagFor(id);
  },
  submit(flag) {
    const c = list.find((x) => flagFor(x.id) === String(flag).trim());
    if (!c) return null;
    module.exports.solve(c.id);
    return c;
  },
  status() {
    return list.map((c) => ({ ...c, solved: solved.has(c.id), solvedAt: solved.get(c.id) || null }));
  },
  reset() { solved.clear(); },
};
