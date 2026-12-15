# 🧰 Herramientas incluidas y entorno recomendado

## Incluidas en el repositorio (`tools/`)
| Herramienta | Para qué | Ejemplo |
|---|---|---|
| `hybrid/candela-hybrid.js` | genkeys, encrypt/decrypt x-key/x-iv, bit-flip de IV, JWE con jwk propio | `node tools/hybrid/candela-hybrid.js decrypt att.key.pem <x-key> <x-iv> <data>` |
| `hybrid/mitm_candela.py` | Addon de mitmproxy: sustitución automática de llave pública + descifrado/re-cifrado en vivo + tamper | `mitmdump -s tools/hybrid/mitm_candela.py -p 8081 --set tamper='{"amount":6000}'` |
| `jwt/candela-jwt.js` | none, key confusion, kid, jku, jwks, crack, nested JWE | `node tools/jwt/candela-jwt.js confusion http://localhost:3000` |
| `turbo-intruder/*.py` | OTP + XFF, race single-packet, GraphQL aliases | pegar en Turbo Intruder |
| `race/race.js` | race condition con last-byte sync en Node | `node tools/race/race.js <url> <token> '<json>' 20` |
| `burp-extension/PROMPT_EXTENSION.md` | **Orden para crear la extensión** tipo Turbo Intruder (Montoya) | pegar en Claude Code |
| `appsecsweep/sweep.js` | Runner que explota los 48 hallazgos (solucionario ejecutable) | `npm run sweep` |
| `wordlists/candela-secrets.txt` | Wordlist para secretos JWT | `hashcat -m 16500` |

## Entorno recomendado
- **Burp Suite** (Community sirve para casi todo; Pro para Scanner y Collaborator) + extensiones: **JWT Editor**, **Turbo Intruder**, **InQL**, **Hackvertor**, **Param Miner**, **Logger++**, **Autorize** (BOLA/BFLA con dos sesiones), **JS Miner**, **DOM Invader** (incluido).
- **mitmproxy** (scripting en Python para cifrado), **Postman/Insomnia**, **jq**.
- **jwt_tool**, **hashcat**, **ffuf**, **nuclei**, **SSTImap**, **clairvoyance**, **graphw00f**, **ysoserial / phpggc**.
- **Frida + objection** (móvil), **jadx**, **apktool**.
- LLM: **garak**, **promptfoo**, **PyRIT**.

## Autorize para BOLA/BFLA (muy útil en la evaluación)
1. Inicia sesión como `pentester` en el navegador.
2. En otra ventana privada registra un segundo usuario y copia su `Authorization: Bearer ...`.
3. Autorize → pega el header del segundo usuario → navega con el primero: Autorize repite cada request con el otro token y marca *Bypassed!* donde la API no valida al dueño (`/api/v1/accounts/{id}`, `/api/v1/users/{id}/public`, GraphQL `account`, KYC...).
