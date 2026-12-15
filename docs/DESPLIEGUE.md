# 🚀 Dónde y cómo configurar los ambientes

> ⚠️ **Candela App contiene ejecución remota de código real** (SSTI, deserialización), SSRF y fugas de datos **por diseño**. Lo ideal es correrla **en local**. Si la publicas en la nube, usa siempre `LAB_KEY` (acceso protegido) y una cuenta de servicio **sin permisos**.

## Opción 1 · Local con Node (recomendada para practicar con Burp)

```bash
git clone https://github.com/Deust0/CandelaVulnerableApp.git
cd CandelaVulnerableApp
npm install          # instala dependencias y compila el bundle JS (postinstall)
npm start            # http://localhost:3000
```
- Requisitos: Node.js 20 o superior.
- Usuario: `pentester / Pentester123!`. Banca: `/`. Laboratorio (retos, guías, flags): `/lab.html`.
- Burp: configura el navegador de Burp (o FoxyProxy) y navega a `http://localhost:3000`. En Firefox, para que localhost pase por el proxy, pon `network.proxy.allow_hijacking_localhost = true` en `about:config` (o usa `http://127.0.0.1.nip.io:3000` si tienes DNS).
- WebCrypto (cifrado híbrido) solo funciona en **contextos seguros**: `localhost`/`127.0.0.1` o HTTPS. Si accedes por la IP de tu LAN (`http://192.168...`), el cifrado del navegador falla. Usa localhost, un túnel HTTPS o Cloud Run.
- Variables opcionales: `PORT` (3000), `FLAG_SEED` (cambia las flags), `LAB_KEY` (protege el acceso), `PUBLIC_URL` (URL pública para OAuth/jku detrás de un proxy).
- Reiniciar datos: Scoreboard → *reset de datos*. Las llaves RSA se guardan en `data/keys.json` (bórralo para regenerarlas).

## Opción 2 · Docker (aislado, recomendado)

```bash
docker compose up -d --build      # http://localhost:3000  (solo escucha en 127.0.0.1)
docker compose logs -f            # verás "[+] Reto resuelto: ..." cuando explotes algo
docker compose down               # apaga y borra el estado
```
El contenedor corre como usuario sin privilegios; si practicas la RCE, solo comprometes el contenedor.

## Opción 3 · Firebase (Firebase Hosting + Cloud Run) ✅ sí se puede

Firebase Hosting solo sirve contenido estático, así que el backend Node corre en **Cloud Run** y Firebase Hosting le reenvía todo el tráfico con un *rewrite* (ya configurado en `firebase.json`). Así obtienes `https://<proyecto>.web.app` con HTTPS (WebCrypto funciona).

**Requisitos:** proyecto de Firebase en plan **Blaze** (Cloud Run lo exige; con tráfico de laboratorio el costo suele ser cero o mínimo), `gcloud` y `firebase-tools` instalados.

```bash
# 0. Variables
export PROJECT_ID=tu-proyecto-firebase
export REGION=us-central1
export LAB_KEY=$(openssl rand -hex 16); echo "Guarda tu LAB_KEY: $LAB_KEY"

# 1. Login y proyecto
gcloud auth login
gcloud config set project $PROJECT_ID
firebase login
cp .firebaserc.example .firebaserc && sed -i "s/TU-PROYECTO-FIREBASE/$PROJECT_ID/" .firebaserc

# 2. Cuenta de servicio SIN permisos (si alguien logra RCE, no puede tocar tu proyecto)
gcloud iam service-accounts create candela-lab-sa --display-name "Candela lab (sin permisos)"

# 3. Desplegar el backend en Cloud Run desde el código fuente (usa el Dockerfile)
gcloud run deploy candela-app \
  --source . \
  --region $REGION \
  --service-account candela-lab-sa@$PROJECT_ID.iam.gserviceaccount.com \
  --set-env-vars LAB_KEY=$LAB_KEY,FLAG_SEED=$(openssl rand -hex 8),PUBLIC_URL=https://$PROJECT_ID.web.app,FIREBASE_COOKIES=1 \
  --max-instances 1 --min-instances 0 --memory 512Mi \
  --allow-unauthenticated
# (Firebase Hosting necesita invocar el servicio: por eso el acceso real lo controla LAB_KEY)

# 4. Publicar Firebase Hosting con el rewrite hacia Cloud Run
firebase deploy --only hosting

# 5. Entrar al laboratorio
#    https://$PROJECT_ID.web.app/lab-login?key=$LAB_KEY   (deja la cookie candela_lab por 7 días)
```

Notas importantes:
- **Cookies:** Firebase Hosting solo reenvía al backend la cookie `__session`. Con `FIREBASE_COOKIES=1` la app guarda todas sus cookies dentro de `__session` = base64url(JSON), por ejemplo `{"oauth_state":"...","candela_prefs":"..."}`. Para el reto de deserialización edita `candela_prefs` **dentro** de ese JSON (es una capa más de ingeniería inversa). Si prefieres cookies normales, usa directamente la URL `https://candela-app-xxxx.run.app` (sin `FIREBASE_COOKIES` y con `PUBLIC_URL` apuntando a esa URL).
- `--max-instances 1`: el estado (usuarios, saldos, retos) vive **en memoria**; con varias instancias verías datos distintos. Si la instancia escala a 0, el estado se reinicia (las flags no cambian mientras `FLAG_SEED` sea el mismo).
- Las llaves RSA se regeneran en cada instancia nueva (los tokens antiguos dejan de servir: vuelve a iniciar sesión).
- En Cloud Run el puerto interno es **8080**: úsalo en los payloads de SSRF/XXE/jku (`http://127.1:8080/internal/core-banking/secrets`).
- Burp con la nube: agrega la cookie `candela_lab` (o el header `x-lab-key`) a tus herramientas; en Burp: *Settings → Sessions → Session handling rules* o *Match and Replace* agregando `x-lab-key: <LAB_KEY>`.
- Sweep contra la nube: `LAB_KEY=... INTERNAL_PORT=8080 npm run sweep -- https://$PROJECT_ID.web.app`
- Apagar: `gcloud run services delete candela-app --region $REGION` y `firebase hosting:disable`.

**Alternativa sin Firebase Hosting:** solo el paso 3 (la URL `https://candela-app-xxxxx.run.app` ya tiene HTTPS). Para máxima privacidad, despliega con `--no-allow-unauthenticated` y accede con `gcloud run services proxy candela-app --region $REGION --port 3000` → `http://localhost:3000` (solo tú, autenticado con tu cuenta de Google).

> **¿Por qué no Cloud Functions?** La app escribe archivos (llaves, avatares, sistema de archivos simulado) y mantiene estado en memoria. Cloud Functions tiene el sistema de archivos de solo lectura y varias instancias; Cloud Run con 1 instancia es el equivalente correcto.

## Opción 4 · VPS en internet (DigitalOcean, Hetzner, Vultr...) con HTTPS

Docker + Caddy (certificado Let's Encrypt automático) en un VPS **dedicado solo al lab**. Droplet recomendado: Ubuntu 24.04, 1 vCPU / 2 GB, autenticación por SSH key.

1. Entra al VPS: `ssh root@<IP>`
2. Si el repo es **privado**, crea una *deploy key* de solo lectura:
   ```bash
   ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub
   ```
   Pégala en GitHub → repo → *Settings → Deploy keys → Add deploy key* (sin *write access*).
3. Clona e instala (sin dominio usa `<ip-con-guiones>.sslip.io`; con dominio pásalo como argumento):
   ```bash
   git clone git@github.com:<usuario>/CandelaVulnerableApp.git && cd CandelaVulnerableApp && bash deploy/vps/instalar.sh
   ```
4. El script imprime la URL de entrada `https://<dominio>/lab-login?key=<LAB_KEY>`. La `LAB_KEY` queda en `.env`, junto con `COMPOSE_FILE`, para que `docker compose` ya incluya Caddy sin pasar `-f`.
5. Herramientas desde tu PC: `LAB_KEY=... INTERNAL_PORT=8080 npm run perfil-burp -- https://<dominio>` (y lo mismo para `npm run sweep`).

| Tarea | Comando (en el VPS, dentro del repo) |
|---|---|
| Actualizar | `git pull && bash deploy/vps/instalar.sh` |
| Reiniciar el lab (DB en memoria) | `docker compose restart candela` |
| Ver logs / certificado | `docker compose logs -f caddy candela` |
| Apagar | `docker compose down` |

> ⚠️ **No corras `npm start` detrás de nginx/Caddy en el mismo host**: las peticiones desde `127.0.0.1` no piden `LAB_KEY` (lo necesita el reto de SSRF) y todo internet entraría como loopback. Con el compose, Caddy llega desde otro contenedor y la protección funciona.
> 💸 Un Droplet apagado **se sigue cobrando**: destrúyelo al terminar (o guarda un snapshot).

## Opción 5 · Otras alternativas
| Plataforma | Cómo | Nota |
|---|---|---|
| Máquina virtual (VirtualBox/UTM) | Ubuntu + Docker, red *host-only* | Ideal para practicar RCE sin miedo |
| Render / Railway / Fly.io | Deploy desde el Dockerfile, con `LAB_KEY` | Plan gratuito suficiente |
| GitHub Codespaces | `npm install && npm start`, puerto 3000 **privado** | Rápido para practicar desde cualquier PC |
| Kali / Parrot | Local con Node + Burp | Todo en una sola VM |

## Estructura del proyecto
```
src/server.js            servidor Express + lab (scoreboard, guías, reset, lab gate)
src/lib/                 db en memoria, JWT/JWE vulnerable, llaves, retos, fakefs
src/modules/             un archivo por familia de vulnerabilidades (api, hybrid, tokens, injection, oauth, graphql, llm, kyc, reverse)
client-src/              fuente del frontend (se compila a public/js/app.bundle.min.js + .map)
public/                  páginas de la app + vendor.sec.min.js (ofuscado)
docs/                    guías por módulo, checklist, plataformas, despliegue, AppSecSweep
tools/                   CLI de cifrado híbrido, addon mitmproxy, forjador JWT, Turbo Intruder, race, prompt de extensión Burp, sweep
appsecsweep/             OpenAPI v1/v0 y hallazgos esperados (ground truth)
```
