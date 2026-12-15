# 🎯 Temas y dónde practicarlos y profundizar

Ruta sugerida para cada tema: **1) Candela App** (aquí, con guía) → **2) laboratorios guiados** → **3) entornos tipo examen / CTF**.

> Los nombres de laboratorios pueden cambiar con el tiempo; si un enlace exacto no existe, busca el tema dentro de la plataforma.

| # | Tema | Candela App | PortSwigger Web Security Academy (gratis) | Otras plataformas y laboratorios |
|---|---|---|---|---|
| 1 | **Cifrado híbrido** (x-key/x-iv, JWE en body/query, sustitución de llave pública) | Módulo *hybrid* (4 retos) | No hay labs específicos; practica *Insecure deserialization* y *JWT* para el razonamiento | **DVBA / Damn Vulnerable Bank** (Android, cifrado de requests), **InsecureBankv2**, **OWASP MASTG / UnCrackable apps** (crypto en cliente), **CryptoHack** (CBC bit-flipping, padding oracle), **cryptopals** sets 2-3, **HTB** retos *Crypto* |
| 2 | **OWASP API Top 10** (BOLA, BOPLA, BFLA...) | Módulo *api* (10 retos) | *API testing*, *Access control*, *Business logic*, *SSRF* | **OWASP crAPI**, **vAPI**, **DVAPI**, **APIsec University** (cursos gratis), **TryHackMe** salas *OWASP API Security Top 10*, **HTB Academy** *API Attacks*, **Pixi** |
| 3 | **JWT / JWE** (key confusion, kid, jku, none) | Módulo *jwt* (6 retos) | *JWT attacks* (8 labs, incluyendo *algorithm confusion*, *jku*, *kid traversal*) | **TryHackMe** *JWT Security*, **HTB** máquinas con JWT, **jwt_tool wiki** (playbook), **PentesterLab** badge *JWT* / *Unix* |
| 4 | **SSTI** | Módulo *ssti* | *Server-side template injection* (7 labs) | **HackTricks SSTI**, **PayloadsAllTheThings**, **TryHackMe** *SSTI*, **HTB** máquinas (Doctor, Late, Neonify) |
| 5 | **XXE** | Módulo *xxe* | *XXE injection* (9 labs, incluyendo OOB y blind) | **TryHackMe** *XXE*, **HTB Academy** *Web Attacks*, **PortSwigger XXE cheat sheet** |
| 6 | **OAuth 2.0** (bypass por respuesta, code injection, redirect_uri) | Módulo *oauth* (2 retos) | *OAuth authentication* (6 labs) | **oauth.tools** / **OAuth 2.0 Playground**, **PentesterLab** *OAuth*, **HTB Academy** *OAuth Attacks*, papers de Doyensec y Detectify sobre OAuth |
| 7 | **JavaScript** (secretos en bundles, source maps) | Módulo *js* (2 retos) | *Information disclosure*, *DOM-based*, *Client-side prototype pollution* | **Juice Shop** (score board oculto, retos de JS), **HackTheBox** retos *Web*, **Bug bounty**: programas públicos (Intigriti, HackerOne) con recon de JS |
| 8 | **Rate limit y race conditions** (Turbo Intruder) | Módulo *ratelimit* (2 retos + ejemplo seguro) | *Race conditions* (6 labs, single-packet attack), *Authentication* (brute force, 2FA) | **Turbo Intruder** (BApp + ejemplos), **HTB** retos *Web*, **TryHackMe** *Race Conditions*, charla de James Kettle *Smashing the state machine* |
| 9 | **GraphQL** | Módulo *graphql* (5 retos) | *GraphQL API vulnerabilities* (5 labs) | **DVGA** (Damn Vulnerable GraphQL Application), **HTB Academy** *GraphQL*, **TryHackMe** *GraphQL*, InQL / graphw00f |
| 10 | **Ingeniería inversa de payloads protegidos** | Módulo *reverse* (1 reto) | *DOM-based*, *Web cache*, uso de DevTools | **OWASP MASTG Crackmes**, **Frida CodeShare**, **HTB** retos *Reversing* y *Mobile*, **DVBA**, **AndroGoat**, **iGoat** |
| 11 | **Interoperabilidad JSON** | Módulo *json* (2 retos) | *Web LLM*/*API* para contexto; *HTTP request smuggling* (mismo concepto: parser differentials) | Investigación de **Bishop Fox** *An Exploration of JSON Interoperability Vulnerabilities* (labs en Docker en GitHub), **PayloadsAllTheThings** |
| 12 | **Mass Assignment** / Prototype Pollution | Módulo *massassign* (3 retos) | *API testing* (mass assignment), *Prototype pollution* (client y server-side, 10 labs) | **crAPI**, **vAPI**, **Juice Shop**, **DOMInvader** (Burp) |
| 13 | **Deserialización insegura** | Módulo *deser* | *Insecure deserialization* (10 labs: Java, PHP, Ruby) | **HTB** máquinas (Celestial (Node), Arkham, JSON), **TryHackMe** *Insecure Deserialisation*, ysoserial/phpggc labs |
| 14 | **LLM / Prompt injection / agentes** | Módulo *llm* (4 retos) | *Web LLM attacks* (4 labs con LLM real: APIs excesivas, inyección indirecta, output handling) | **Gandalf (Lakera)**, **HackAPrompt**, **Prompt Airlines (Wiz)**, **Damn Vulnerable LLM Agent (WithSecure)**, **OWASP FinBot CTF**, **Immersive Labs AI challenge**, **Crucible (Dreadnode)**, **TryHackMe** *AI/LLM* |
| 15 | **OAuth 2.0 Code Injection** | Reto *oauth-code-injection* | *OAuth* (labs de robo de code vía redirect_uri) | **RFC 9700** (OAuth 2.0 Security BCP), sección *Authorization Code Injection*; **PentesterLab** OAuth |
| 16 | **Bypass de liveness** | Módulo *liveness* (2 retos) | n/a | **OWASP MASTG** (Frida, bypass de SDKs), **iBeta/ISO 30107-3** (teoría PAD), **DeepFaceLive** / OBS VirtualCam (laboratorio propio), investigaciones de **iProov** y **ENISA** sobre *remote identity proofing* |
| ★ | **AppSecSweep / escáneres** | `/appsecsweep.html` + `npm run sweep` | Burp Scanner sobre los labs | **OWASP ZAP** baseline/full scan, **Nuclei**, **Semgrep** (SAST sobre `src/`), **Schemathesis** (fuzzing con OpenAPI), **RESTler** |

## Ruta de estudio sugerida (2-3 semanas)

1. **Semana 1 (API y autenticación):** Candela módulos *api*, *jwt*, *massassign*, *ratelimit* → PortSwigger *API testing*, *JWT*, *Race conditions* → crAPI completo.
2. **Semana 2 (inyecciones y lógica):** *ssti*, *xxe*, *deser*, *graphql*, *json* → PortSwigger SSTI/XXE/GraphQL → DVGA.
3. **Semana 3 (lo diferencial de banca):** *hybrid*, *reverse*, *oauth*, *liveness*, *llm* → DVBA (Android) → PortSwigger *OAuth* y *Web LLM attacks* → Gandalf hasta el nivel 8.
4. **Simulacro:** reinicia Candela (*reset total*), ponte un timer de 4 horas y resuelve sin mirar las guías. Escribe un reporte con la plantilla del checklist. Luego corre `npm run sweep` y compara.

## Referencias clave
- OWASP API Security Top 10 2023 · OWASP Top 10 for LLM Applications 2025 · OWASP WSTG · OWASP MASTG/MASVS
- RFC 9700 (OAuth 2.0 Security BCP), RFC 7636 (PKCE), RFC 7516 (JWE), RFC 8725 (JWT BCP)
- HackTricks, PayloadsAllTheThings, PortSwigger Research (Kettle: *Smashing the state machine*, *Server-side prototype pollution*)
