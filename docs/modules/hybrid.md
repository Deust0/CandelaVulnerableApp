# 🔐 Cifrado híbrido (x-key / x-iv) y JWE

> Patrón muy usado por bancos y fintech: el **body** o los **query params** viajan cifrados con AES y la llave AES viaja "envuelta" con RSA en el header `x-key`; el IV va en `x-iv`. La idea es "proteger" el tráfico frente a proxys como Burp. **No es un control de autenticación ni de integridad**: si el cliente puede cifrar, el atacante también.

## Cómo funciona en Candela

```
1. GET /api/secure/handshake            -> { publicKey: <RSA pública del servidor> }
2. Navegador genera aesKey (32 bytes) + iv (16 bytes)
   data  = base64( AES-256-CBC(aesKey, iv, JSON) )
   x-key = base64( RSA-OAEP-SHA256(publicKeyServidor, aesKey) )
   x-iv  = base64( iv )
   x-client-pubkey = base64(PEM de la llave pública del dispositivo)  <- para cifrar la respuesta
3. POST /api/secure/transfer   headers: x-key, x-iv, x-client-pubkey   body: {"data":"..."}
   GET  /api/secure/profile?data=...&x-key=...&x-iv=...   (variante en query params)
4. Respuesta: headers x-key/x-iv (aesKey nueva cifrada con x-client-pubkey) + {"data":"..."}
```

Código fuente del cliente: `client-src/secure.js` (visible en el source map `/js/app.bundle.min.js.map`).

**Herramientas del repo:** `tools/hybrid/candela-hybrid.js` (CLI Node, sin dependencias) y `tools/hybrid/mitm_candela.py` (addon de mitmproxy que automatiza la sustitución de llave).

---

### <a id="hyb-decrypt-own"></a>Reto 1 · Descifra tu propio tráfico ★★

**Objetivo:** la respuesta cifrada de `/api/secure/profile` contiene un campo que la UI no muestra. Obtén la flag y envíala en el Scoreboard.

**Razonamiento:** la respuesta se cifra con la llave pública que envía el cliente en `x-client-pubkey`. ¿Quién genera esa llave? El navegador... o tú.

<details><summary>🧭 Ruta de explotación paso a paso</summary>

**Opción A: Burp + CLI (recomendada, es la técnica real)**

1. Genera tu par de llaves:
   ```bash
   node tools/hybrid/candela-hybrid.js genkeys att
   node tools/hybrid/candela-hybrid.js server-key http://localhost:3000
   ```
2. En **Inicio → Documentos** pulsa **Ver mis datos** y envía `GET /api/secure/profile?...` a **Repeater**.
3. Reemplaza el header `x-client-pubkey` por el contenido de `att.pub.b64`.
4. Envía la petición. Copia de la respuesta los headers `x-key`, `x-iv` y el campo `data`.
5. Descifra:
   ```bash
   node tools/hybrid/candela-hybrid.js decrypt att.key.pem '<x-key>' '<x-iv>' '<data>'
   ```
6. Busca `_internal.hiddenFlag` y envíala en el Scoreboard.

**Opción B: DevTools**

1. Abre `Sources` → `app.bundle.min.js` → como hay source map, verás `secure.js`.
2. Pon un breakpoint en `decrypt()` dentro de `CandelaSecure`, en la línea del `JSON.parse(...)`.
3. Pulsa **Ver mis datos** (Inicio → Documentos) e inspecciona el objeto completo: verás `_internal`.

**Opción C: consola.** `await (await Candela.getSecure()).request('GET','/api/secure/profile',{})` devuelve el objeto completo descifrado.

</details>

**Remediación:** nunca enviar al cliente datos que no debe ver (filtrar en el servidor). El cifrado en la capa de aplicación no oculta nada al dueño del dispositivo.

---

### <a id="hyb-key-substitution"></a>Reto 2 · Sustitución de llave pública en el handshake ★★★

**Objetivo:** transferir **más de S/ 5,000** por el canal cifrado (el límite lo aplica el navegador antes de cifrar y agrega `clientRiskCheck: "PASSED"`).

**Razonamiento:** el navegador cifra `x-key` con **la llave que venga en la respuesta** de `/api/secure/handshake`, sin *pinning*. Si en esa respuesta pones **tu** llave pública, el navegador cifrará con ella, y como tú tienes la privada podrás descifrar, editar y volver a cifrar con la llave real del servidor. El servidor asume que "si vino cifrado, vino de nuestra app" y no revalida el monto.

<details><summary>🧭 Ruta de explotación paso a paso</summary>

**Manual con Burp:**

1. `node tools/hybrid/candela-hybrid.js genkeys att`: copia el valor JSON de `publicKey` que imprime.
2. Burp → *Proxy → Options → Match and Replace*, o intercepta la **respuesta** de `GET /api/secure/handshake` (activa *Intercept responses*).
3. Reemplaza el valor de `"publicKey"` por tu PEM (con los `\n`). Recarga la página de Inicio para que la app haga un nuevo handshake.
4. Haz una transferencia normal de S/ 100. Intercepta `POST /api/secure/transfer`.
5. Descifra el request con **tu** llave privada:
   ```bash
   node tools/hybrid/candela-hybrid.js decrypt att.key.pem '<x-key>' '<x-iv>' '<data>'
   ```
6. Cambia `amount` a `6000` y vuelve a cifrar con la llave **real** del servidor (`server.pub.pem`):
   ```bash
   node tools/hybrid/candela-hybrid.js encrypt server.pub.pem '{"fromAccount":"CA-1003","toAccount":"CA-1004","amount":6000,"memo":"x","clientRiskCheck":"PASSED"}'
   ```
7. Reemplaza `x-key`, `x-iv` y `data` en la petición interceptada y envíala. Aparece la flag en un toast. Para verla en Burp, reemplaza también `x-client-pubkey` por tu `att.pub.b64` y descifra la respuesta.

**Automatizado con mitmproxy:**

```bash
mitmdump -s tools/hybrid/mitm_candela.py -p 8081 --set tamper='{"amount": 6000}'
```

Navega por el proxy 8081, haz una transferencia de S/ 100 y el addon la convierte en S/ 6,000. En consola verás request y response en claro.

</details>

**Remediación:** autenticación y autorización en el servidor (el monto/límite se valida **siempre** del lado servidor); *certificate/key pinning* en apps móviles; la llave pública del servidor debe venir embebida en la app o firmada, nunca de una respuesta modificable; usar TLS correctamente (el cifrado adicional no reemplaza controles).

---

### <a id="hyb-cbc-iv-flip"></a>Reto 3 · Ticket maleable: bit-flipping sobre el IV ★★★★

**Objetivo:** confirmar un ticket pre-aprobado por un monto **mayor a S/ 500** sin conocer la llave AES (vive solo en el servidor).

**Razonamiento:** `ticket = base64(iv || AES-256-CBC(json))` **sin MAC**. En CBC: `P1 = D(C1) ⊕ IV`. Si cambias un bit del IV, cambia el mismo bit del primer bloque en claro, y el resto del mensaje no se ve afectado. El formato en claro es público: `{"amt":"00100","to":...`. Los primeros 16 bytes son exactamente `{"amt":"00100","`.

```
índice: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
byte:   { " a m t " : " 0 0 1  0  0  "  ,  "
```

<details><summary>🧭 Ruta de explotación paso a paso</summary>

1. En **Transferencias → Operaciones pre-aprobadas** genera una operación por **100**. Copia el ticket.
2. Cambia el byte 10 del IV (el `1` de `00100`) a `9`: `IV[10] ^= ord('1') ^ ord('9')`.
   ```bash
   node tools/hybrid/candela-hybrid.js flip '<ticket>' 10 1 9
   ```
   (Para `90100`, usa el offset 8: `0 → 9`. Ojo con tu saldo.)
3. Pega el nuevo ticket y pulsa **Confirmar ticket**. La respuesta muestra `decoded.amt = "00900"` y la flag.

En Burp: *Decoder* (Base64 → Hex), edita el byte 0x0A y vuelve a codificar.

</details>

**Remediación:** cifrado autenticado (AES-GCM / ChaCha20-Poly1305) o *Encrypt-then-MAC*; mejor aún, guardar el estado del ticket en el servidor (ID opaco) en lugar de confiar en datos cifrados del cliente.

---

### <a id="hyb-jwe-query-confused"></a>Reto 4 · JWE en query params: servidor confundido por `jwk` ★★★★

**Objetivo:** obtener el estado de cuenta de **Valentina** (sub = 2).

**Razonamiento:**
1. El estado de cuenta se pide con `GET /api/secure/jwe/statement?jwe=<JWE compacto>` (RSA-OAEP-256 + A256GCM hacia la llave `enc` de `/.well-known/jwks.json`).
2. La identidad sale del payload cifrado (`sub`) y no de la sesión: "solo nuestra app sabe cifrar". Falso: la llave es **pública**.
3. La respuesta se cifra hacia el `jwk` que viene en el **header protegido** del JWE de la petición. Si pones tu propio jwk, el servidor cifra para ti.

<details><summary>🧭 Ruta de explotación paso a paso</summary>

1. Observa la petición original: pulsa **Inicio → Documentos → Estado de cuenta** y decodifica la primera parte del JWE (base64url) en Burp Decoder. Verás `{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"candela-enc-1","jwk":{...}}`.
2. Genera tu llave y un JWE con `sub: 2` y tu jwk:
   ```bash
   node tools/hybrid/candela-hybrid.js genkeys att
   node tools/hybrid/candela-hybrid.js jwe http://localhost:3000 att '{"sub":2,"scope":"statement"}'
   ```
3. Haz el GET (no hace falta ni siquiera sesión). La respuesta es `{"jwe":"..."}`.
4. Descifra con tu privada:
   ```bash
   node tools/hybrid/candela-hybrid.js jwe-decrypt att.key.pem '<jwe de la respuesta>'
   ```
5. `privateBankerNote` contiene la flag.

**Variante solo con navegador:** en la consola, `await Candela.jweStatement(2)`.

</details>

**Remediación:** la identidad sale **siempre** del token de sesión validado; JWE da confidencialidad, no autenticidad del emisor (usar JWS firmado y anidado, verificado); la llave de respuesta debe estar registrada y ligada al dispositivo/sesión (*device binding*) y no aceptarse desde el propio mensaje.

---

### Gatekeeper v3: esquema JWE_DIR (el del gatekeeper real)

Muchos bancos ponen un **gatekeeper** delante de los microservicios. El v3 de Candela usa el mismo esquema que soporta la extensión **AppSecSweep** (perfil `"contenido": "JWE_DIR"`):

| Elemento | Formato |
|---|---|
| `x-key` (cabecera) | Base64URL( RSA-OAEP-256 (SHA-256 / MGF1-SHA256) de la llave AES **binaria** de 32 bytes ) |
| `x-iv` (cabecera) | Base64URL( IV de **12 bytes** ) |
| Body | `{"data":"<JWE>"}` con header `{"alg":"dir","enc":"A256GCM"}`, llave cifrada **vacía** y el **mismo IV** de `x-iv` |
| Respuesta | `{"data":"<JWE>"}` con la **misma llave e IV** del request (`SAME_KEY`) |

Llave pública: `GET /api/gk/v3/handshake`. Endpoint: `POST /api/gk/v3/accounts/detail` con body lógico `{"accountId": 1003}`.

### <a id="gk-plaintext-fallback"></a>Reto 5 · Gatekeeper v3: "modo contingencia" ★★

**Objetivo:** que el gatekeeper procese tu petición **sin cifrar**.

<details><summary>🧭 Solución paso a paso</summary>

1. Primero hazlo bien (para tener línea base): `node tools/hybrid/candela-hybrid.js gk3 http://localhost:3000 <tu-token> '{"accountId":1003}'`. Verás `x-key`, `x-iv`, el JWE y la respuesta descifrada.
2. Ahora en Repeater quita **todo** lo criptográfico: borra `x-key`, `x-iv` y manda el JSON lógico tal cual (o `{"data":"{\"accountId\":1003}"}`, que es lo que envía AppSecSweep):
   ```http
   POST /api/gk/v3/accounts/detail
   Authorization: Bearer <token>
   Content-Type: application/json

   {"accountId":1003}
   ```
3. Respuesta 200 en claro con `x-gk-mode: contingencia` y la flag. El gatekeeper tiene un *fallback* para "cuando el cifrado falla" que nadie apagó.

**Con AppSecSweep:** módulo `JWE_GATEKEEPER` → prueba *"Texto plano sin cifrar (sin x-key/x-iv)"* → debe salir **✖ Falla**.

</details>

**Remediación:** el gatekeeper debe rechazar (400/415) todo mensaje sin `x-key`/`x-iv`/`data` en las rutas protegidas; no hay "modo contingencia" en producción.

### <a id="gk-bola-cifrado"></a>Reto 6 · Gatekeeper v3: BOLA detrás del cifrado ★★★

**Objetivo:** leer la cuenta **1002** (Valentina) por el canal **cifrado**.

<details><summary>🧭 Solución paso a paso</summary>

1. Observa el reto 5: en claro, pedir `{"accountId":1002}` devuelve `MS-403`. Parece que hay control de acceso...
2. Pero cuando el mensaje **llega cifrado**, el microservicio asume que "ya pasó por el gatekeeper" y no valida al dueño. Los escáneres que no cifran **nunca** ven esto: reciben `GK-4xx` y concluyen que no hay nada.
3. Cifra tú:
   ```bash
   node tools/hybrid/candela-hybrid.js gk3 http://localhost:3000 <tu-token> '{"accountId":1002}'
   ```
   La respuesta descifrada trae `holder: "Valentina Rojas"`, el saldo y la flag.
4. **Con AppSecSweep:** carga `appsecsweep/burp/perfil-candela.json` (ambiente *Candela gatekeeper v3*), marca `§1003§` en el JSON lógico y ejecuta `AUTHZ` + `PATH_ID`; o usa la pestaña **AppSec Sweep 🔓** en Repeater: edita `accountId` en el texto plano y la extensión vuelve a cifrar.

</details>

**Remediación:** la autorización es del microservicio, siempre, con la identidad del token; el cifrado de transporte no es un control de acceso. Además: anti-replay (nonce/timestamp firmado) y **nunca** reutilizar el IV de GCM para la respuesta (con la misma llave, reutilizar el nonce rompe la confidencialidad y la integridad de GCM).

---

### Checklist rápido de cifrado híbrido en una auditoría real

- [ ] ¿De dónde sale la llave pública del servidor? (¿respuesta modificable? ¿pinning?)
- [ ] ¿Puedo registrar o enviar mi propia llave de respuesta (`x-client-pubkey`, `jwk`, `deviceKey`)?
- [ ] ¿AES-CBC sin MAC? → padding oracle / bit-flipping. ¿IV fijo o reutilizado? ¿llave AES derivada de algo predecible?
- [ ] ¿La llave AES o la privada están en el JS/APK? (buscar `importKey`, `privateKey`, `-----BEGIN`)
- [ ] ¿El servidor revalida las reglas de negocio después de descifrar?
- [ ] ¿Funciona igual en query params (GET) que en el body? ¿Acepta peticiones sin cifrar (`data` ausente → JSON plano)?
- [ ] Hooking: `crypto.subtle.encrypt/decrypt`, `CryptoJS.AES.encrypt` → registrar el texto plano antes de cifrar (ver guía de ingeniería inversa).
