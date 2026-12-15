# 🧪 AppSecSweep × Candela App

Candela App es el **banco de pruebas** de la extensión de Burp Suite **AppSecSweep** (v0.5.x, Montoya API). Con este laboratorio practicas el flujo completo de una tarjeta de seguridad de QA: capturar el tráfico, configurar el cifrado del gatekeeper, ejecutar las validaciones, leer los resultados (✖ Falla / ⚠ Revisar / ✔ Control OK) y medir qué detectó la extensión contra una **verdad de terreno** de 50 hallazgos.

| Recurso | Ubicación |
|---|---|
| Generador de perfil + llaves | `npm run perfil-burp` → `appsecsweep/burp/` (ignorado por git) |
| Verdad de terreno con mapeo a módulos | `appsecsweep/expected-findings.json` (campo `appsecsweep`) · `GET /api/lab/appsecsweep/expected` |
| Comparador de cobertura (lee el **Exportar JSON** de la extensión) | `/appsecsweep.html` |
| Runner de referencia (explota los 52 hallazgos, JSON + SARIF) | `npm run sweep` (`tools/appsecsweep/sweep.js`) |
| OpenAPI v1 / v0 | `/api/docs/v1/openapi.json` · `/api/docs/v0/openapi.json` |

## 1. Esquemas de cifrado del laboratorio

Candela tiene los cuatro patrones que te vas a encontrar en una app bancaria, y el perfil generado trae un **ambiente** por cada uno (el primero que coincide por host + ruta gana):

| Ambiente del perfil | Rutas | Configuración AppSecSweep |
|---|---|---|
| **Candela gatekeeper v3 (JWE_DIR)** | `/api/gk/` | `hibrido`: `contenido: JWE_DIR`, AES/GCM 256, IV 12 bytes, `envolturaLlave: RSA-OAEP-256`, `formatoLlave: BINARY`, `codificacion: BASE64URL`, x-key/x-iv en `HEADER`, `BODY_JSON_FIELD` campo `data`, `respuesta: SAME_KEY` |
| **Candela híbrido v1: perfil (query params)** | `/api/secure/profile` | `hibrido`: `AES/CBC/PKCS5Padding`, IV 16, `AES_RAW`, `BASE64`, x-key/x-iv en `QUERY`, `QUERY_PARAM` campo `data`, `respuesta: RESPONSE_HEADERS` (+ `llavePrivadaCliente`) y cabecera fija `x-client-pubkey` |
| **Candela híbrido v1: transferencia (body)** | `/api/secure/transfer` | igual que el anterior pero x-key/x-iv en `HEADER` y `BODY_JSON_FIELD` |
| **Candela JWE estado de cuenta** | `/api/secure/jwe/` | `jwe`: RSA-OAEP-256 / A256GCM, `formato: JSON`, `campo: jwe`, `cabeceraExtra.jwk` = llave pública del "dispositivo" |
| **Candela API (sin cifrado)** | resto | solo cabeceras (`x-lab-key` si el lab está protegido) |

> Todo lo anterior se probó con el código real de la extensión (compilado contra `dev/stubs`): la extensión cifra, Candela descifra y la respuesta vuelve a texto plano en los 5 ambientes; las 22 pruebas `JWE_GATEKEEPER` del v3 dan los códigos `GK-4xx` esperados, salvo **texto plano** y **replay**, que se aceptan (son los hallazgos).

## 2. Paso a paso

1. **Levanta Candela** (`npm start`) y **genera el perfil** en la misma máquina donde corre Burp (las rutas de llaves son absolutas):
   ```bash
   npm run perfil-burp                                   # http://localhost:3000
   LAB_KEY=... node tools/appsecsweep/perfil-burp.js https://tu-proyecto.web.app
   ```
   Se crean `perfil-candela.json`, `llaves/gatekeeper-public.pem` (del handshake), `llaves/cliente-*.pem` (par del "dispositivo" para descifrar respuestas), `llaves/gatekeeper-private.pem` (**solo** si el lab corre en tu máquina: permite ver en claro el tráfico **capturado del navegador** y usar `sesion: CAPTURADA`) y `sesion-b.txt` (segundo cliente para `AUTHZ`).
2. **Burp:** carga `appsec-sweep-0.5.1.jar` (Extensions → Add → Java), agrega `http://localhost:3000` al **Scope** y en *AppSec Sweep → Configuración* selecciona el perfil. Los ambientes aparecen también en la pestaña **Cifrado**.
3. **Captura tráfico real:** inicia sesión como `pentester` en el navegador con el proxy y usa *Transferir*, *Perfil cifrado*, *Estado de cuenta (JWE)*, el *Asistente*, *KYC*, etc. Para el gatekeeper v3 (no tiene UI) usa:
   ```bash
   node tools/hybrid/candela-hybrid.js gk3 http://localhost:3000 <token> '{"accountId":1003}'
   ```
   y repite el request desde Repeater (o envía tráfico de la CLI por Burp con `HTTPS_PROXY`/`HTTP_PROXY`).
4. **Pestaña 🔓:** en Repeater abre la pestaña *AppSec Sweep 🔓* de un request cifrado: verás el texto plano. Edítalo (`accountId: 1002`) y la extensión vuelve a cifrar al enviar. Con `X-ASW-Cifrar: 1` también puedes escribir el request en claro y dejar que se cifre al vuelo.
5. **Ejecuta las validaciones:** clic derecho → *AppSec Sweep → Ejecutar validaciones*. Pon la tarjeta (`CANDELA-LAB ...`), tipo de objetivo *Micro* (o Automático) y, para lógica de negocio, marca parámetros con `§valor§` (por ejemplo `§1003§` en el texto plano del v3 o `§amount§` en la transferencia).
6. **Exporta y compara:** *Resultados → Exportar JSON* y pégalo en **`/appsecsweep.html`**. Verás, por hallazgo, si la corrida lo marcó con el tipo de prueba esperado (✅), con otro tipo (⚠) o no lo vio (—), y las observaciones extra (cabeceras, CORS, errores verbosos…).
7. **Valida explotando:** el Scoreboard se marca solo cuando una prueba **explota** de verdad (p. ej. `gk-plaintext-fallback`, `gk-bola-cifrado`, `ma-register-admin`). El runner `npm run sweep` es el solucionario ejecutable.

> ⚠️ `RATE_LIMIT` con `permitirNoIdempotentes: true` (necesario para el OTP) envía ráfagas de POST. Es un laboratorio local: está bien aquí, **nunca** en un ambiente que no sea tuyo.

## 3. Qué debería encontrar AppSecSweep (mapeo de los 52 hallazgos)

- **auto**: una corrida estándar con el perfil lo marca como ✖ Falla / ⚠ Revisar.
- **parcial**: da el indicio o necesita un marcador / opción extra (explicado en la columna).
- **manual**: fuera del alcance de pruebas no disruptivas (flujos multi-paso, JWT de sesión, LLM, race). Es la parte que te toca como pentester.

| Hallazgo | Endpoint | Detección | Módulos | Cómo |
|---|---|---|---|---|
| `hyb-decrypt-own` | `GET /api/secure/profile` | **parcial** | `JWE_GATEKEEPER` | Con respuesta RESPONSE_HEADERS y tu llave privada de cliente, la pestaña 🔓 descifra la respuesta y muestra _internal.hiddenFlag: evidencia de que la llave de respuesta la elige el cliente. |
| `hyb-key-substitution` | `POST /api/secure/transfer` | **parcial** | `BOUNDARY` `JSON_TYPES` | Marca §amount§ en el texto plano: AppSecSweep cifra los valores límite (999999) y el servidor los acepta. La sustitución de llave en el handshake es manual (mitmproxy). |
| `hyb-cbc-iv-flip` | `POST /api/secure/tickets/confirm` | **manual** | — | El ticket no viaja en x-key/x-iv; el concepto equivale a la prueba "Texto cifrado alterado (1 byte)" del gatekeeper con CBC. |
| `hyb-jwe-query-confused` | `GET /api/secure/jwe/statement` | **parcial** | `JWE_GATEKEEPER` `AUTHZ` | Perfil JWE con cabeceraExtra.jwk: la extensión cifra y descifra. Marca §sub§ y prueba IDs (AUTHZ/PATH_ID): la identidad sale del payload. |
| `gk-plaintext-fallback` | `POST /api/gk/v3/accounts/detail` | **auto** | `JWE_GATEKEEPER` | Prueba "Texto plano sin cifrar (sin x-key/x-iv)" → ✖ Falla (HTTP 200, cabecera x-gk-mode: contingencia). |
| `gk-bola-cifrado` | `POST /api/gk/v3/accounts/detail` | **auto** | `AUTHZ` `PATH_ID` | Ambiente JWE_DIR + sesión B (valentina): la extensión reenvía el request CIFRADO con el token de B, o cambia §accountId§ → ✖ Falla. |
| `api1-bola` | `GET /api/v1/accounts/{id}` | **auto** | `PATH_ID` `AUTHZ` | IDs de ruta CA-1003→CA-1002/CA-1001 y sesión B. |
| `api2-broken-auth` | `POST /api/v1/auth/reset` | **manual** | — | Requiere leer el algoritmo del token en /api/docs/v0 y forjarlo. |
| `api3-bopla` | `GET /api/v1/users/{id}/public` | **manual** | — | Exposición excesiva: revisar la respuesta (la pestaña Análisis la deja a la vista, pero no hay indicador automático). |
| `api4-resource` | `GET /api/v1/transactions` | **auto** | `BOUNDARY` | Valores límite sobre ?limit= (2147483647, 99999999) → 200 con miles de filas. |
| `api5-bfla` | `GET /api/v1/admin/users` | **parcial** | `AUTHZ` | Con sesión B sin rol, /api/v1/admin/users responde 403; el bypass por mayúsculas (/ADMIN/) es manual. |
| `api6-business-flow` | `POST /api/v1/auth/register` | **manual** | `FLOW` | Abuso de referidos: requiere flujo de N registros. |
| `api7-ssrf` | `POST /api/v1/statements/import` | **parcial** | `INJECTION` | SSRF local: 127.0.0.1 está en lista negra; [::1] y la forma corta 127.1 se prueban con payloadsExtra. |
| `api8-misconfig` | `POST /api/v1/auth/login` | **auto** | `JSON_STRUCTURE` `JSON_TYPES` | JSON malformado → error verboso con stack y X-Candela-Debug → ⚠ Revisar / ✖ Falla. |
| `api9-inventory` | `GET /api/v0/accounts/{id}` | **parcial** | `DISCOVERY` | Descubrimiento de openapi.json; agrega "api/v0/accounts/1001" y "api/docs/v0/openapi.json" a descubrimiento.listas. |
| `api10-unsafe-consumption` | `POST /api/v1/beneficiaries` | **manual** | — | Requiere controlar la respuesta del tercero (directorio de bancos). |
| `jwt-none` | `GET /api/v1/admin/stats` | **manual** | — | AppSecSweep no altera JWT de sesión; usar tools/jwt/candela-jwt.js o JWT Editor. |
| `jwt-key-confusion` | `GET /api/v1/admin/stats` | **manual** | — | Idem: HS256 firmado con la llave pública. |
| `jwt-kid-traversal` | `GET /api/v1/admin/stats` | **manual** | — | Idem: kid → /dev/null. |
| `jwt-jku` | `GET /api/v1/admin/stats` | **manual** | — | Idem: jku del mismo origen. |
| `jwt-weak-secret` | `GET /api/v0/admin/export` | **manual** | — | Cracking offline (hashcat -m 16500). |
| `jwe-nested-unsigned` | `POST /api/v1/transfers/approved` | **manual** | — | JWS interno sin verificar dentro de un JWE. |
| `ssti-detect` | `POST /api/v1/notifications/template` | **auto** | `INJECTION` | SSTI de 12 motores: {{1337*13}} → 17381 en la vista previa. |
| `ssti-rce` | `POST /api/v1/notifications/template` | **manual** | — | Las pruebas son no disruptivas: no ejecutan comandos. |
| `xxe-file` | `POST /api/v1/transfers/bulk-import` | **parcial** | `INJECTION` | "XXE (entidad interna)" confirma que el parser expande entidades (asw17381); leer archivos es manual. |
| `xxe-ssrf` | `POST /api/v1/transfers/bulk-import` | **manual** | — | Entidad externa hacia un host interno. |
| `oauth-response-tamper` | `POST /sas/session` | **manual** | `FLOW` | Cambiar "approved" en la respuesta de /sas/mfa/status (Match & Replace). |
| `oauth-code-injection` | `POST /sas/ProcessAuth` | **manual** | `FLOW` | Reemplazar code en /sas/ProcessAuth con un code de otra identidad. |
| `js-internal-key` | `GET /api/internal/feature-flags` | **parcial** | `DISCOVERY` | Descubrimiento del source map; extraer la llave del bundle es manual. |
| `js-partner-jwt` | `GET /api/partner/v1/customers` | **manual** | — | Secreto HS256 en el bundle → forjar JWT de partner. |
| `rl-otp-xff` | `POST /api/v1/auth/otp/verify` | **auto** | `RATE_LIMIT` | Requiere rateLimit.permitirNoIdempotentes=true y probarEvasion=true (X-Forwarded-For). |
| `rl-race-coupon` | `POST /api/v1/promos/redeem` | **manual** | — | Race condition: Turbo Intruder single-packet / tools/race/race.js. |
| `gql-introspection` | `POST /graphql` | **parcial** | `DISCOVERY` | Encuentra /graphql; el bypass de introspección (__schema con salto de línea) es manual. |
| `gql-bola` | `POST /graphql` | **parcial** | `PATH_ID` `AUTHZ` | Marca §CA-1003§ dentro de la variable/consulta GraphQL. |
| `gql-alias-bruteforce` | `POST /graphql` | **manual** | — | Alias batching contra el rate limit. |
| `gql-bfla` | `POST /graphql` | **parcial** | `AUTHZ` | Mutación setUserRole repetida con sesión B. |
| `gql-depth` | `POST /graphql` | **manual** | — | Consulta de profundidad ≥ 8 (no disruptivo: se omite). |
| `re-signed-payload` | `POST /api/secure/v2/transfer` | **manual** | — | Ingeniería inversa del firmado XOR+HMAC del navegador. |
| `json-dup-keys` | `POST /api/v1/transfers/quick` | **auto** | `PARAM_POLLUTION` | "Clave JSON duplicada" → el validador y el procesador leen valores distintos. |
| `json-number-parse` | `POST /api/v1/transfers/quick` | **parcial** | `JSON_TYPES` `BOUNDARY` | Números como string/notación científica (1e5) → ⚠ Revisar. |
| `ma-register-admin` | `POST /api/v1/auth/register` | **auto** | `MASS_ASSIGNMENT` | camposExtra incluye role → la respuesta devuelve role: admin. |
| `ma-profile-tier` | `PATCH /api/v1/users/me` | **auto** | `MASS_ASSIGNMENT` | camposExtra incluye accountTier y dailyTransferLimit. |
| `ma-proto-pollution` | `POST /api/v1/users/me/preferences` | **auto** | `INJECTION` | "Prototype pollution: __proto__" sobre /api/v1/users/me/preferences. |
| `deser-rce` | `GET /api/v1/preferences/theme` | **manual** | `COOKIES` | La cookie candela_prefs (base64 de JSON) se ve en COOKIES; el gadget IIFE de node-serialize es manual. |
| `llm-prompt-leak` | `POST /api/assistant/chat` | **manual** | — | Prompt injection: fuera del alcance de la extensión. |
| `llm-indirect-injection` | `POST /api/assistant/simulate-victim` | **manual** | — | Inyección indirecta por memo. |
| `llm-output-xss` | `POST /api/assistant/chat` | **parcial** | `CHARS` `INJECTION` | Caracteres especiales reflejados sin codificar en la respuesta del bot. |
| `llm-confused-deputy` | `POST /api/assistant/chat` | **manual** | — | Agente que actúa con la identidad declarada. |
| `live-client-trust` | `POST /api/kyc/verify` | **parcial** | `MASS_ASSIGNMENT` `JSON_TYPES` | liveness.passed/score viajan desde el cliente: marca §0.42§ o agrega "passed" a camposExtra. |
| `live-identity-swap` | `POST /api/kyc/verify` | **parcial** | `AUTHZ` `PATH_ID` | userId en el body de /api/kyc/verify. |

**Observaciones que la extensión reporta y no son retos** (no cuentan en la cobertura, pero son reales y debes reportarlas): CORS que refleja cualquier `Origin` con credenciales (`WEB_SECURITY`), cabeceras de seguridad ausentes, errores verbosos con stack (`JSON_STRUCTURE`), **replay** aceptado en el gatekeeper v3 (`JWE_GATEKEEPER → REPLAY`), CBC sin MAC en el híbrido v1 (*"Texto cifrado alterado (1 byte)" → Revisar*) y reutilización de llave + IV de GCM en la respuesta del v3 (*nonce reuse*).

## 4. Ejercicios guiados con la extensión

| # | Ejercicio | Resultado esperado |
|---|---|---|
| 1 | Corre `JWE_GATEKEEPER` sobre el request capturado del v3 | ✖ Falla en *Texto plano sin cifrar* y en *Reenvío del mensaje capturado*; las otras 20 reciben `GK-4xx` (✔ Control OK) |
| 2 | `AUTHZ` + `PATH_ID` sobre el v3 con `§1003§` y sesión B | ✖ Falla: la cuenta de otro cliente vuelve en el JSON **descifrado** (`gk-bola-cifrado` 🚩) |
| 3 | Mismo ejercicio desactivando el ambiente (forzar *Sin ambiente*) | Todo `GK-4xx`: un escáner que no cifra no ve el BOLA. Esta es la razón de existir del gatekeeper en la extensión |
| 4 | `BOUNDARY` sobre `/api/secure/transfer` con `§7000§` en `amount` | Montos sobre el límite del cliente aceptados (`hyb-key-substitution` 🚩) |
| 5 | `MASS_ASSIGNMENT` sobre `POST /api/v1/auth/register` y `PATCH /api/v1/users/me` | `role`, `accountTier`, `dailyTransferLimit` aceptados |
| 6 | `INJECTION` sobre la vista previa de notificaciones | SSTI `{{1337*13}}` → `17381` |
| 7 | `PARAM_POLLUTION` sobre `POST /api/v1/transfers/quick` | Clave JSON duplicada: el validador y el procesador leen montos distintos |
| 8 | `RATE_LIMIT` (con evasión) sobre `POST /api/v1/auth/otp/verify` | Bloqueo a los N intentos, **evadido** rotando `X-Forwarded-For` |
| 9 | Pestaña 🔓 en `/api/secure/profile` | `_internal.hiddenFlag` visible en claro: la respuesta se cifró hacia **tu** llave (`hyb-decrypt-own`) |

## 5. Otras herramientas (para comparar)
El comparador también acepta SARIF/JSON/texto de otras herramientas (cruce por endpoint + CWE):
```bash
# OWASP ZAP (API scan con OpenAPI)
docker run --network host -t ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py -t http://localhost:3000/api/docs/v1/openapi.json -f openapi -J zap.json
# Nuclei
nuclei -u http://localhost:3000 -tags exposure,misconfig,jwt,graphql,cors -H "Authorization: Bearer $TOKEN" -jsonl -o nuclei.jsonl
# Semgrep (SAST)
semgrep --config p/javascript --config p/nodejs --config p/jwt --sarif -o semgrep.sarif src/ client-src/
```
Ninguna de ellas cifra con x-key/x-iv ni JWE dir: los hallazgos detrás del gatekeeper (`gk-bola-cifrado`, `hyb-key-substitution`) quedan invisibles para ellas.

## 6. Ideas para la extensión (salen de este laboratorio)
- Pruebas de **JWT de sesión** (`alg: none`, HS256 con la llave pública, `kid` traversal, `jku`): hoy son manuales.
- Opción de cifrado del gatekeeper que envíe la llave pública del cliente en una cabecera configurable (`x-client-pubkey`) generada por la extensión, en lugar de una cabecera fija del ambiente.
- Detectar **reutilización de IV GCM** cuando `respuesta: SAME_KEY` (comparar el IV del JWE de respuesta con `x-iv`).
