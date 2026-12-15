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
2. En el dashboard pulsa **Ver perfil cifrado** y envía `GET /api/secure/profile?...` a **Repeater**.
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
3. Pulsa **Ver perfil cifrado** e inspecciona el objeto completo: verás `_internal`.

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
3. Reemplaza el valor de `"publicKey"` por tu PEM (con los `\n`). Recarga el dashboard para que la app haga un nuevo handshake.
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

1. En el dashboard genera un ticket por **100**. Copia el ticket.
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

1. Observa la petición original: pulsa **Estado de cuenta (JWE)** y decodifica la primera parte del JWE (base64url) en Burp Decoder. Verás `{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"candela-enc-1","jwk":{...}}`.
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

### Checklist rápido de cifrado híbrido en una auditoría real

- [ ] ¿De dónde sale la llave pública del servidor? (¿respuesta modificable? ¿pinning?)
- [ ] ¿Puedo registrar o enviar mi propia llave de respuesta (`x-client-pubkey`, `jwk`, `deviceKey`)?
- [ ] ¿AES-CBC sin MAC? → padding oracle / bit-flipping. ¿IV fijo o reutilizado? ¿llave AES derivada de algo predecible?
- [ ] ¿La llave AES o la privada están en el JS/APK? (buscar `importKey`, `privateKey`, `-----BEGIN`)
- [ ] ¿El servidor revalida las reglas de negocio después de descifrar?
- [ ] ¿Funciona igual en query params (GET) que en el body? ¿Acepta peticiones sin cifrar (`data` ausente → JSON plano)?
- [ ] Hooking: `crypto.subtle.encrypt/decrypt`, `CryptoJS.AES.encrypt` → registrar el texto plano antes de cifrar (ver guía de ingeniería inversa).
