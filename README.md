# 🕯️ Candela App: laboratorio de pentesting AppSec bancario

**Candela App** es una banca digital deliberadamente vulnerable, en la línea de OWASP Juice Shop, para preparar evaluaciones de **hacking AppSec**. Tiene buenas prácticas visibles (cifrado híbrido, JWE, OAuth + MFA, KYC con prueba de vida, firmas de payload, rate limiting) y cada una esconde una falla típica de banca. La **banca** (`/`) se ve y se comporta como un banco real, sin pistas; el **laboratorio** (`/lab.html`) está aparte, con retos, guías paso a paso, checklist y el aviso en vivo de flags `FLAG{...}`.

> ⚠️ **Solo para uso educativo, en local o en un entorno privado.** Contiene RCE real (SSTI, deserialización). Ver [docs/DESPLIEGUE.md](docs/DESPLIEGUE.md).

## Inicio rápido
```bash
npm install && npm start        # http://localhost:3000   (o: docker compose up -d --build)
```
Usuario: `pentester / Pentester123!` · Víctimas: `valentina` (CA-1002), `mateo` (CA-1004), `admin` (CA-1001) y 12 clientes más (CA-1005 a CA-1016) con nombres aleatorios, distintos en cada instalación (se derivan de `FLAG_SEED`) y estables al reiniciar el lab

| Página | Qué hay |
|---|---|
| `/` | **Banco Candela**: la banca por internet que atacas (login, cuentas, transferencias, pagos programados, asistente virtual, verificación de identidad, perfil) |
| `/lab.html` | **Inicio del laboratorio**: usuarios, mapa de dónde está cada módulo en la banca, simulaciones, reset y aviso en vivo de flags |
| `/scoreboard.html` | 50 retos en 15 módulos, dificultad, pistas progresivas, envío de flags, reset |
| `/guide.html` | Guía paso a paso por módulo (razonamiento → explotación → remediación) |
| `/docs.html?d=checklist` | **Checklist con payloads** de todos los temas |
| `/docs.html?d=plataformas` | **Dónde practicar y profundizar** cada tema (PortSwigger, HTB, THM, crAPI, DVGA, Gandalf...) |
| `/docs.html?d=despliegue` | Local, Docker y **Firebase (Hosting + Cloud Run)** |
| `/appsecsweep.html` | Banco de pruebas de la extensión de Burp **AppSecSweep**: perfil con los 4 esquemas de cifrado (`npm run perfil-burp`), mapeo de los 50 hallazgos a sus módulos y comparador que lee su *Exportar JSON* |

## Módulos y retos
| Módulo | Retos |
|---|---|
| 🔐 Cifrado híbrido (x-key/x-iv, JWE en body y query) | descifrar tráfico propio · **sustitución de llave pública en el handshake** · bit-flipping del IV (CBC sin MAC) · JWE con `jwk` embebido (servidor confundido) |
| 🧩 OWASP API Top 10 2023 | API1 a API10 (BOLA, token de reseteo predecible, BOPLA, recursos, BFLA, referidos, SSRF, misconfig, API v0, consumo de terceros) |
| 🎟️ JWT / JWE | `alg: None` · **RS256→HS256 key confusion** · kid traversal · jku · secreto débil · JWE anidado sin verificar |
| 🧪 SSTI | detección · RCE en Nunjucks con bypass de lista negra |
| 📄 XXE | lectura de archivos (bypass de `file://`) · XXE→SSRF |
| 🔑 OAuth 2.0 | **bypass de MFA cambiando un parámetro de la respuesta** · **Authorization Code Injection en SAS/ProcessAuth** |
| 🕵️ JavaScript compilado | llave interna en el source map · secreto HMAC ofuscado → JWT de partner |
| ⏱️ Rate limit / race | OTP + `X-Forwarded-For` · race condition de cupón · ejemplo **no vulnerable** para comparar |
| ◈ GraphQL | bypass de introspección · BOLA · fuerza bruta con aliases · mutación oculta · profundidad |
| 🔬 Ingeniería inversa | payload XOR + firma HMAC en JS ofuscado |
| 🔀 Interoperabilidad JSON | claves duplicadas · `parseInt` vs `Number` |
| 📝 Mass assignment | registro admin · tier/límite · prototype pollution |
| 📦 Deserialización | node-serialize (IIFE) |
| 🤖 LLM (OWASP LLM Top 10 2025) | fuga de system prompt · inyección indirecta + agencia excesiva · output XSS · confused deputy |
| 🪪 Liveness | confianza en el veredicto del cliente · suplantación con foto de documento |

## Herramientas (`tools/`)
CLI de cifrado híbrido, addon de **mitmproxy** para sustitución de llave pública, forjador JWT/JWE, scripts de **Turbo Intruder**, race en Node, **prompt para crear una extensión de Burp tipo Turbo Intruder** (`tools/burp-extension/PROMPT_EXTENSION.md`) el generador de perfil para la extensión **AppSecSweep** (`npm run perfil-burp`) y el runner de referencia (`npm run sweep`), que explota y confirma los 50 hallazgos (JSON + SARIF). Incluye un **gatekeeper v3** con el esquema JWE_DIR (x-key + JWE dir/A256GCM con IV = x-iv) para practicar pruebas detrás del cifrado.

## Licencia
MIT. Úsalo solo contra sistemas propios o con autorización.
