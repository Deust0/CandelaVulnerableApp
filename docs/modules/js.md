# 🕵️ Vulnerabilidades en JavaScript compilado (secretos en el frontend)

Los frontends modernos se compilan (webpack/esbuild/Vite), se minifican y a veces se ofuscan, pero **todo lo que el navegador ejecuta, el atacante lo puede leer**. Candela publica `/js/app.bundle.min.js` **y su source map** `/js/app.bundle.min.js.map`.

### Metodología

1. Lista los JS: DevTools → Sources, Burp → *Target → Site map → filtro por .js*, `katana -jc`, `gau`, `waybackurls`.
2. Busca source maps: comentario `//# sourceMappingURL=` al final, o prueba `<archivo>.js.map`. Reconstruye el árbol con `sourcemapper`, `unwebpack-sourcemap` o directamente en DevTools.
3. Busca secretos y endpoints:
   ```bash
   curl -s localhost:3000/js/app.bundle.min.js | grep -Eo '"/api/[^"]+"|x-[a-z-]+|[A-Za-z0-9+/]{16,}={0,2}' | sort -u
   # herramientas: trufflehog filesystem, gitleaks, SecretFinder, LinkFinder, jsluice, nuclei -t exposures/
   ```
4. Desofusca: prettier, https://deobfuscate.io, `webcrack`, `synchrony`. Revisa arrays de strings en base64, `atob(...)`, `split('').reverse()`, `String.fromCharCode`.
5. Ejecuta las funciones del propio bundle desde la consola cuando sea más fácil que entenderlas (ver guía de ingeniería inversa).

### <a id="js-internal-key"></a>Llave interna en el bundle ★★
<details><summary>🧭 Ruta de explotación</summary>

1. Abre `/js/app.bundle.min.js.map`: en `sourcesContent` aparece `client-src/app.js` **con comentarios**:
   `TODO(dev-team): remover antes de pasar a producción. Llave interna ... GET /api/internal/feature-flags con header x-internal-key`.
2. En el bundle minificado la llave está partida: `["ik","live","candela","4d1f8e2b"].join("_")`.
3. `GET /api/internal/feature-flags` con `x-internal-key: ik_live_candela_4d1f8e2b` → flags internos (revela herramientas del agente LLM, API v0, etc.) + flag.
4. Bonus: `?debug=1` expone `Candela._debug.featureFlags()` en la consola.

</details>

**Remediación y buenas prácticas:** Ningún secreto (llaves HMAC, API keys, credenciales de partners) debe estar en el JavaScript del navegador: todo lo que se envía al cliente es público, aunque esté minificado u ofuscado. Firma y emite los tokens en el backend. No publiques source maps en producción. Agrega escaneo de secretos en CI (gitleaks, trufflehog) y rota de inmediato cualquier llave expuesta.

### <a id="js-partner-jwt"></a>Secreto HMAC del partner → JWT forjado ★★★
<details><summary>🧭 Ruta de explotación</summary>

1. En el source map: `const _ps = ['NjIwMi1lMmM5YTNmNy0=', 'ck50UnAtZE5j']` y `partnerSecret()` que hace `atob` de cada parte → `join('')` → `reverse()`.
2. Calcúlalo en consola (o simplemente ejecuta la función del bundle):
   ```js
   ['NjIwMi1lMmM5YTNmNy0=','ck50UnAtZE5j'].map(atob).join('').split('').reverse().join('')
   // 'cNd-pRtNr-7f3a9c2e-2026'
   ```
3. `Candela.partnerDemoToken()` genera un token con `scope: accounts:read`. El comentario revela que existe `customers:read:all`.
4. Forja el token:
   ```bash
   node tools/jwt/candela-jwt.js sign-hs 'cNd-pRtNr-7f3a9c2e-2026' '{"alg":"HS256","typ":"JWT"}' '{"partner":"x","scope":"customers:read:all"}'
   ```
5. `GET /api/partner/v1/customers` con `Authorization: Bearer <token>` → listado de clientes con documento y teléfono + flag.

</details>

**Remediación:** ningún secreto en el frontend (los tokens se emiten en el backend), no publicar source maps en producción (o protegerlos), *secret scanning* en CI, rotar todo secreto expuesto.
