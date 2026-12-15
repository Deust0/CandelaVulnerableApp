# Orden para crear la extensión "Candela Racer" (tipo Turbo Intruder) para Burp Suite

Copia y pega el siguiente prompt en Claude Code (en una carpeta vacía con JDK 17+ y Gradle). Está escrito para que el agente genere una extensión completa, compilable y probada contra Candela App.

---

```text
Crea una extensión de Burp Suite llamada "Candela Racer" usando la API Montoya (net.portswigger.burp.extensions:montoya-api, última versión) en Java 17 con Gradle (Kotlin DSL), que produzca un único JAR con `./gradlew jar`.

OBJETIVO: probar y abusar de rate limits y race conditions de forma similar a Turbo Intruder, pero con flujos guiados para pentesting bancario.

REQUISITOS FUNCIONALES
1. Menú contextual "Send to Candela Racer" sobre cualquier request (Proxy, Repeater, Target). Abre una pestaña propia (Suite tab) con:
   - Editor de la request con marcadores de inserción §...§ (varios marcadores permitidos).
   - Panel de "Modo de ataque":
     a) RACE: N copias idénticas (o con payloads distintos) liberadas a la vez.
        - Si el servidor negocia HTTP/2: usar single-packet attack (api.http().sendRequests(list, HttpMode.HTTP_2) en paralelo).
        - Si es HTTP/1.1: implementar last-byte sync con sockets propios: abrir N conexiones (TLS si aplica, respetando el upstream proxy configurado en Burp), escribir toda la request menos el último byte, esperar a que todas estén listas (CountDownLatch) y enviar el último byte simultáneamente. Medir el jitter.
     b) BRUTE con rotación de identidad: generador de payloads + rotación de headers de IP (X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP, CF-Connecting-IP, Forwarded: for=) cada K intentos (K configurable).
     c) GRAPHQL ALIASES / BATCHING: a partir de una operación GraphQL con un argumento marcado, generar una sola request con M aliases (p0..pM) o un arreglo JSON de M operaciones, y dividir el espacio de payloads en tantas requests como haga falta.
     d) JSON ARRAY BATCH: envolver el body en un arreglo de M objetos variando el campo marcado.
   - Generadores de payload: rango numérico con padding (0000-9999), lista desde archivo, lista pegada, fechas, y "conjuntos combinados" (pitchfork / cluster bomb).
   - Control de concurrencia (hilos, requests por conexión, delay, límite de requests por segundo).
2. DETECTOR DE RATE LIMIT ("¿Es vulnerable?"): asistente que, dada una request de login/OTP/PIN:
   - Envía X intentos fallidos y detecta el bloqueo (429, 423, Retry-After, cambio de longitud, de texto o de tiempo).
   - Luego prueba automáticamente bypasses: cada header de IP, variaciones del identificador (mayúsculas, espacios, %00, +alias@), otra sesión/cookie, cambio de path (case, slash final, /v1→/v2), método alternativo, HTTP/1.0 vs 2.
   - Emite un veredicto VULNERABLE / NO VULNERABLE por técnica con evidencia, y crea un Audit Issue en Burp (api.siteMap().add(AuditIssue...)) con severidad, request/response de evidencia y remediación.
3. RESULTADOS: tabla ordenable (índice, payload, status, longitud, tiempo, offset de llegada en ms, coincidencias de regex/flag) con filtros, y resaltado de respuestas "distintas" (clustering por status+longitud). Doble clic abre la request/response en un visor Montoya. Exportar CSV/JSON.
4. SOPORTE DE CIFRADO HÍBRIDO (modo opcional "x-key/x-iv"):
   - Configurar URL de handshake (GET que devuelve {publicKey}), algoritmo RSA-OAEP-SHA256 + AES-256-CBC/PKCS7, y ubicación del ciphertext (body JSON "data" o query params data/x-key/x-iv).
   - Antes de enviar cada request: tomar el JSON en claro del editor (con marcadores), sustituir el payload, generar aesKey/iv aleatorios, cifrar, envolver la llave con la publicKey del servidor y colocar x-key, x-iv y data.
   - Generar un par RSA propio y enviarlo en x-client-pubkey para descifrar cada respuesta y mostrarla en claro en la tabla.
5. SCRIPTING: un editor que acepte scripts Python estilo Turbo Intruder (queueRequests/handleResponse) ejecutados con Jython si está disponible; si no, ofrecer las mismas capacidades con plantillas en la UI.
6. Persistencia de la configuración por proyecto (api.persistence().extensionData()).

REQUISITOS NO FUNCIONALES
- No bloquear el hilo de Swing: todo el envío en ExecutorService; cancelar con un botón Stop.
- Respetar el scope de Burp y pedir confirmación si el host está fuera de scope.
- Logging en la pestaña Output de la extensión.
- Tests unitarios (JUnit 5) para: generadores de payload, construcción de aliases GraphQL, cifrado/descifrado híbrido (compatibilidad con Node crypto: RSA-OAEP SHA-256 con MGF1 SHA-256) y el detector de bypass (servidor HTTP falso).
- README con instalación (Extensions → Add → Java → JAR) y ejemplos.

VALIDACIÓN CONTRA EL LABORATORIO (Candela App en http://localhost:3000):
- Race: POST /api/v1/promos/redeem {"code":"BIENVENIDA500"} con Authorization Bearer → más de una respuesta con "timesRedeemed" > 1.
- Brute + XFF: POST /api/v1/auth/otp/verify {"username":"mateo","otp":"§0000§","newPassword":"Mateo12345!"} tras POST /api/v1/auth/otp/request → encontrar el OTP. El detector debe marcar X-Forwarded-For como VULNERABLE.
- NO vulnerable: POST /api/v1/auth/pin/verify {"pin":"§0000§"} → el detector debe concluir NO VULNERABLE (bloqueo por cuenta).
- GraphQL aliases: POST /graphql mutation verifyCardPin(cardId:501, pin:"§§") → PIN encontrado en ≤ 4 requests.
- Cifrado híbrido: POST /api/secure/transfer con body en claro {"fromAccount":"CA-1003","toAccount":"CA-1004","amount":§100§,"clientRiskCheck":"PASSED"} → requests cifradas válidas y respuestas descifradas en la tabla.
Al terminar, compila el JAR, ejecuta los tests y resume cómo cargarlo en Burp.
```

---

## Alternativa rápida sin extensión
Los scripts de `tools/turbo-intruder/` funcionan directamente en Turbo Intruder (BApp Store):
- `otp_xff_bruteforce.py`: OTP + rotación de X-Forwarded-For
- `race_coupon_single_packet.py`: race condition con gate (single-packet / last-byte sync)
- `graphql_alias_pin.py`: 2500 intentos por request con aliases GraphQL
