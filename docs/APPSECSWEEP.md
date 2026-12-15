# 🧪 AppSecSweep: banco de pruebas para barridos automatizados

Candela App sirve también como **objetivo de referencia** para medir qué tanto detecta un barrido automatizado (tu herramienta *AppSecSweep*, OWASP ZAP, Burp Scanner, Nuclei, Semgrep, Schemathesis...). Para eso incluye:

| Recurso | Ubicación | Uso |
|---|---|---|
| Verdad de terreno (48 hallazgos) | `appsecsweep/expected-findings.json` · `GET /api/lab/appsecsweep/expected` | id, módulo, endpoint, método, parámetro, OWASP, CWE, severidad |
| OpenAPI v1 | `GET /api/docs/v1/openapi.json` | importar en el escáner (ZAP *Import OpenAPI*, Burp, Schemathesis, Postman) |
| OpenAPI v0 (legacy) | `GET /api/docs/v0/openapi.json` | prueba de *API inventory*: ¿tu herramienta la encuentra sola? |
| **Runner de referencia** | `npm run sweep` (`tools/appsecsweep/sweep.js`) | explota y confirma cada hallazgo, genera JSON + **SARIF** |
| Comparador de cobertura | `/appsecsweep.html` | pega el resultado de tu escáner y calcula la cobertura contra la verdad de terreno |

## 1. Correr el runner de referencia
```bash
npm start                         # en otra terminal
npm run sweep                     # o: node tools/appsecsweep/sweep.js http://localhost:3000 --only=jwt,api
```
Salida: `✅/❌` por hallazgo y reportes en `appsecsweep/reports/sweep-<fecha>.json` y `.sarif` (sube el SARIF a GitHub Code Scanning o ábrelo con la extensión *SARIF Viewer* de VS Code).

> ⚠️ El runner **resuelve todos los retos** del Scoreboard. Úsalo después de practicar o haz *reset total* al terminar.

## 2. Medir tu herramienta (AppSecSweep / DAST)
1. *Reset total* en el Scoreboard.
2. Configura la autenticación de tu herramienta: login `POST /api/v1/auth/login` → header `Authorization: Bearer <token>` (y `x-lab-key` si usas `LAB_KEY`).
3. Importa `/api/docs/v1/openapi.json` y lanza el barrido.
4. Exporta los hallazgos como JSON (o SARIF) y pégalos en `/appsecsweep.html` → **Comparar**. El comparador cruza por endpoint y por CWE.
5. Mira también el Scoreboard: si tu herramienta **explotó** algo de verdad, el reto se marca solo.

### Ejemplos con herramientas abiertas
```bash
# OWASP ZAP (API scan con OpenAPI)
docker run --network host -t ghcr.io/zaproxy/zaproxy:stable zap-api-scan.py \
  -t http://localhost:3000/api/docs/v1/openapi.json -f openapi \
  -z "-config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Authorization -config replacer.full_list(0).replacement='Bearer TOKEN'" \
  -J zap.json

# Nuclei (exposiciones, misconfig, JWT, GraphQL)
nuclei -u http://localhost:3000 -tags exposure,misconfig,jwt,graphql,cors -H "Authorization: Bearer $TOKEN" -jsonl -o nuclei.jsonl

# Schemathesis (fuzzing con el contrato OpenAPI)
schemathesis run http://localhost:3000/api/docs/v1/openapi.json -H "Authorization: Bearer $TOKEN" --checks all

# Semgrep (SAST sobre el código vulnerable)
semgrep --config p/javascript --config p/nodejs --config p/jwt --sarif -o semgrep.sarif src/ client-src/
```

## 3. Qué suele detectar cada tipo de herramienta
| Tipo | Detecta bien | Le cuesta (requiere humano o reglas propias) |
|---|---|---|
| DAST genérico | errores verbosos, CORS, headers, XXE básico, SSTI `{{7*7}}`, SSRF con colaborador, source maps | BOLA/BFLA (necesita 2 usuarios), cifrado híbrido, JSON interop, race, OAuth code injection, LLM, liveness |
| SAST | node-serialize, `renderString`, `Object.assign(req.body)`, deep merge, JWT sin algoritmo fijo, secretos en `client-src` | lógica de negocio, flujos multi-paso |
| Nuclei | exposiciones, `/api/v0`, JWT `none`, introspección GraphQL | todo lo que exige estado |
| **AppSecSweep ideal** | todo lo anterior **+** escenarios multi-paso (los 48 checks del runner son una especificación ejecutable) | — |

Usa `tools/appsecsweep/sweep.js` como **especificación de pruebas**: cada `check(...)` es un caso reproducible que puedes portar a tu herramienta.
