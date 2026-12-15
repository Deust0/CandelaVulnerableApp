# 🔑 OAuth 2.0 / OIDC: bypass de MFA y Authorization Code Injection

**Actores:**
- **Candela ID** (IdP): `/idp/authorize`, `/idp/token`, `/idp/.well-known/openid-configuration`
- **Candela App (cliente "SAS")**: `/sas/login` → IdP → `/sas/callback?code&state` → el JS llama `POST /sas/ProcessAuth {code, state}` → (si hay MFA) `GET /sas/mfa/status?ticket` → `POST /sas/session {ticket, approved}`

Usuario IdP del laboratorio: `pentester / Pentester123!` (tiene MFA push que **siempre** es rechazado).

```
Navegador          Candela App (SAS)              Candela ID (IdP)
   |-- GET /sas/login -->|  set-cookie oauth_state       |
   |<-- 302 /idp/authorize?client_id&redirect_uri&state  |
   |------------------------- login ------------------->|
   |<-- 302 /sas/callback?code=XYZ&state=S --------------|
   |-- POST /sas/ProcessAuth {code, state} -->|-- code -> tokens -->|
   |<-- {status: MFA_REQUIRED, ticket} -------|
   |-- GET /sas/mfa/status?ticket --> {approved:false, status:REJECTED}
   |-- POST /sas/session {ticket, approved} --> token de sesión
```

---

### <a id="oauth-response-tamper"></a>Bypass de MFA cambiando un parámetro de la respuesta ★★
**Objetivo:** iniciar sesión como `pentester` vía Candela ID aunque el push sea rechazado.

<details><summary>🧭 Ruta de explotación paso a paso</summary>

1. En Burp activa **Intercept → Server responses** (o una regla *Match and Replace* sobre el body de la respuesta).
2. En la página de inicio pulsa **Ingresar con Candela ID**, entra con `pentester / Pentester123!`.
3. Observa la secuencia en el HTTP history: `ProcessAuth` → `MFA_REQUIRED` → `mfa/status` (polling).
4. Intercepta la **respuesta** de `GET /sas/mfa/status` y cambia:
   ```json
   {"status":"REJECTED","approved":false}  →  {"status":"APPROVED","approved":true}
   ```
5. El JS del callback cree que el MFA fue aprobado y llama `POST /sas/session {"ticket":"...","approved":true}`. El servidor confía en ese `approved` enviado por el cliente → sesión emitida + flag.
6. Atajo: envía directamente `POST /sas/session {"ticket":"<ticket>","approved":true}` desde Repeater.

**Match and Replace sugerido (Burp):** Response body · `"approved":false` → `"approved":true`.

</details>

**Variantes que debes probar en auditorías:** `"authenticated":false→true`, `"mfaRequired":true→false`, `"status":"FAIL"→"SUCCESS"`, códigos `401→200`, `"role":"user"→"admin"`, y eliminar el paso de MFA llamando directamente al endpoint final.

**Remediación:** el estado de MFA vive **solo** en el servidor (ticket → APPROVED escrito por el servicio de MFA); el endpoint final no acepta veredictos del cliente.

---

### <a id="oauth-code-injection"></a>OAuth 2.0 Authorization Code Injection ★★★★
**Objetivo:** reemplazar el `code` en **SAS/ProcessAuth** por un code emitido para **Valentina**, de modo que Candela lo canjee y cree una sesión con una identidad que no es la tuya.

**Razonamiento:**
- El `code` no está ligado al flujo que lo inició: no hay PKCE (`code_verifier`), ni nonce, ni se comprueba que el `state` corresponda al code.
- El IdP no exige que `redirect_uri` / `client_id` del canje coincidan con los de la emisión.
- Solo falta **conseguir un code de la víctima**: algo en la app registra URLs completas de `/sas/callback`.

<details><summary>🧭 Ruta de explotación paso a paso</summary>

1. **Reconocimiento:** revisa endpoints no autenticados. `GET /api/v1/analytics/page-views` (pixel de marketing en modo debug) registra cada visita a `/sas/callback` **con la query string completa**:
   ```json
   {"url":"/sas/callback?code=Qx8...&state=...","ua":"... CandelaApp/7.2"}
   ```
   Ese code es de Valentina (su app se cerró antes de canjearlo). Los codes duran 10 minutos.
2. **Inicia tu propio flujo:** pulsa *Ingresar con Candela ID* para que Candela te asigne una cookie `oauth_state` válida, y entra con `pentester`.
3. **Intercepta** `POST /sas/ProcessAuth` (Proxy → Intercept on):
   ```json
   {"code":"<TU_CODE>","state":"<TU_STATE>"}
   ```
4. **Reemplaza** solo `code` por el de Valentina y deja tu `state` (que sí coincide con tu cookie).
5. Forward → `{"status":"AUTHENTICATED","user":{"username":"valentina",...}}` + flag. El navegador guarda el token: ahora estás dentro como Valentina.

**Otras fuentes reales de codes filtrados:** `Referer` hacia terceros (analytics, CDNs, imágenes), logs de proxy/WAF, historial del navegador, `redirect_uri` con *open redirect* o validación por prefijo (`https://app.com.evil.com`), `response_mode=fragment` + XSS, *postMessage* sin validar origen.

**Variante inversa (login CSRF):** inyectar **tu** code en la sesión de la víctima para que opere en tu cuenta.

</details>

**Remediación:** PKCE obligatorio (RFC 7636) incluso para clientes confidenciales; `state`/`nonce` ligados a la sesión del navegador y verificados contra el `id_token`; code de un solo uso, ligado a `client_id` + `redirect_uri` exacto (comparación exacta, no por prefijo); no registrar URLs con parámetros sensibles; `Referrer-Policy: no-referrer` en el callback.
