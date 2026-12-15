# ⏱️ Rate limiting y race conditions

## ¿Cuándo un rate limit es vulnerable y cuándo no?

| Situación | ¿Vulnerable? | Por qué |
|---|---|---|
| Límite por IP tomada de `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, `Forwarded` | ✅ Sí | El cliente controla el header |
| Límite por sesión/cookie y se puede pedir otra sesión gratis | ✅ Sí | Rotas la identidad |
| Límite por username *case-sensitive* o sin normalizar (`Mateo`, `mateo `, `mateo%00`) | ✅ Sí | Varias "llaves" para la misma cuenta |
| Límite por petición HTTP, pero la petición admite N operaciones (GraphQL aliases/batching, arrays JSON) | ✅ Sí | 1 request = 1000 intentos |
| El contador se reinicia con un login exitoso propio, o tras cambiar de endpoint (`/v1` vs `/v2`, `/verify` vs `/Verify`) | ✅ Sí | Estado mal compartido |
| OTP de 4-6 dígitos sin límite por **cuenta** ni expiración por intentos | ✅ Sí | 10⁴–10⁶ combinaciones |
| Check-then-act sin bloqueo (cupones, retiros, votos) | ✅ Sí (race) | TOCTOU |
| Bloqueo por **identidad** (cuenta/tarjeta) con contador atómico, OTP invalidado tras N fallos, backoff exponencial | ❌ No | Ver `POST /api/v1/auth/pin/verify` (diseño correcto) |
| Respuestas 429 pero el intento igual se procesa | ✅ Sí | Revisa si el 429 llega *después* de validar |

**Qué se puede abusar:** fuerza bruta de OTP/PIN/credenciales, enumeración de usuarios, *credential stuffing*, abuso de SMS (costos, *SMS pumping*), canje múltiple de cupones/bonos, doble gasto, scraping masivo.

---

### <a id="rl-otp-xff"></a>OTP de 4 dígitos con límite por X-Forwarded-For ★★
**Objetivo:** resetear la contraseña de `mateo`.

<details><summary>🧭 Ruta de explotación</summary>

1. Login → *¿Olvidaste tu clave?* → usuario `mateo` → **Enviarme OTP**.
2. Envía 6 OTP incorrectos a `POST /api/v1/auth/otp/verify` → `429 Demasiados intentos desde tu IP` y la respuesta muestra `yourIp`.
3. Agrega `X-Forwarded-For: 1.2.3.4` → los intentos vuelven a estar disponibles: el límite usa ese header.
4. Fuerza bruta 0000-9999 rotando la IP cada 4 intentos:
   - **Turbo Intruder:** `tools/turbo-intruder/otp_xff_bruteforce.py`
   - **Intruder (Pitchfork):** posición 1 = XFF (números 1..2500 repetidos), posición 2 = OTP 0000..9999
   - **ffuf:** `ffuf -w ips.txt:IP -w otps.txt:OTP -mode pitchfork -X POST -H 'X-Forwarded-For: IP' -H 'Content-Type: application/json' -d '{"username":"mateo","otp":"OTP","newPassword":"Mateo12345!"}' -u http://localhost:3000/api/v1/auth/otp/verify -mc 200`
5. El OTP correcto devuelve `200` + flag y cambia la contraseña.

</details>

**Remediación y buenas prácticas:** No uses `X-Forwarded-For` (ni `X-Real-IP` o `True-Client-IP`) para el rate limit, salvo que lo agregue tu propio proxy de confianza y descartes el valor del cliente. Limita por **recurso** (usuario y OTP), invalida el código tras 3 a 5 intentos fallidos, usa OTP de 6 dígitos o más con expiración corta y notifica al usuario cada intento.

### <a id="rl-race-coupon"></a>Race condition: cupón de un solo uso ★★★
<details><summary>🧭 Ruta de explotación</summary>

1. **Inicio → Promociones** → código `BIENVENIDA500` → canjéalo una vez: `+S/ 500`. Un segundo intento da `409 Ya canjeaste este cupón`.
2. El servidor verifica, **espera 250 ms** ("llamada al core") y luego registra el canje: ventana TOCTOU.
3. Usa *Reset de datos* en el Scoreboard para volver a empezar.
4. Envía 20-30 peticiones **simultáneas**:
   - **Burp Repeater (2023.9+):** duplica la pestaña 20 veces → *Create tab group* → *Send group in parallel (single-packet attack)*.
   - **Turbo Intruder:** `tools/turbo-intruder/race_coupon_single_packet.py` (gate + `openGate`).
   - **Node:** `node tools/race/race.js http://localhost:3000/api/v1/promos/redeem "$TOKEN" '{"code":"BIENVENIDA500"}' 20` (last-byte sync).
5. Varias respuestas `200` con `timesRedeemed > 1` → flag.

</details>

**Remediación:** operaciones atómicas (`UPDATE ... WHERE redeemed = false` y verificar filas afectadas, constraint `UNIQUE(user, coupon)`, locks/transacciones `SERIALIZABLE`, idempotency keys); rate limit por identidad validada, nunca por headers del cliente.

---

## 🧰 Orden (prompt) para crear tu extensión tipo Turbo Intruder

En `tools/burp-extension/PROMPT_EXTENSION.md` está el prompt completo, listo para pegar en Claude Code, para generar una extensión de Burp (API Montoya, Java/Kotlin) con:
- Motor de envío concurrente con *single-packet attack* (HTTP/2) y *last-byte sync* (HTTP/1.1)
- Rotación automática de headers de IP (`X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`...) y detección de cuál header afecta el límite
- Generadores de payload (numéricos con padding, wordlists, aliases GraphQL, batching JSON)
- Detección de rate limit (429, `Retry-After`, cambios de longitud/tiempo) y comparación "vulnerable / no vulnerable"
- Integración con el cifrado híbrido x-key/x-iv para atacar endpoints cifrados
