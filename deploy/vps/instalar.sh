#!/usr/bin/env bash
# Instala Candela App en un VPS Ubuntu (DigitalOcean, Hetzner, Vultr...) con Docker + Caddy (HTTPS automático).
#   sudo bash deploy/vps/instalar.sh                    -> usa <ip-con-guiones>.sslip.io como dominio
#   sudo bash deploy/vps/instalar.sh candela.midominio.com
# Es idempotente: vuelve a correrlo para actualizar después de un git pull.
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "Ejecuta con sudo o como root"; exit 1; }

IP=$(curl -fsS --max-time 3 http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address 2>/dev/null || hostname -I | awk '{print $1}')
DOMAIN="${1:-${IP//./-}.sslip.io}"

echo "==> Docker"
command -v docker >/dev/null || curl -fsSL https://get.docker.com | sh

echo "==> Firewall (SSH, 80, 443)"
if command -v ufw >/dev/null; then
  ufw allow OpenSSH >/dev/null && ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null && ufw --force enable >/dev/null
fi

echo "==> Secretos (.env)"
if [ ! -f .env ]; then
  printf "LAB_KEY=%s\nFLAG_SEED=%s\n" "$(openssl rand -hex 24)" "$(openssl rand -hex 16)" > .env
fi
grep -q '^COMPOSE_FILE=' .env || echo "COMPOSE_FILE=docker-compose.yml:deploy/vps/docker-compose.vps.yml" >> .env
chmod 600 .env

echo "==> Caddy para $DOMAIN"
printf '%s {\n\treverse_proxy candela:8080\n}\n' "$DOMAIN" > deploy/vps/Caddyfile

echo "==> Build y arranque"
docker compose up -d --build   # COMPOSE_FILE en .env incluye el override del VPS

# shellcheck disable=SC1091
. ./.env
echo
echo "✅ Candela App en https://$DOMAIN"
echo "   Entrar (deja una cookie por 7 días): https://$DOMAIN/lab-login?key=$LAB_KEY"
echo "   Laboratorio (retos, guías, flags): https://$DOMAIN/lab.html"
echo "   LAB_KEY: $LAB_KEY   (guárdala; está en $(pwd)/.env)"
echo "   El certificado HTTPS puede tardar ~1 minuto la primera vez: docker compose logs -f caddy"
echo "   Reiniciar el lab: docker compose restart candela · Apagar: docker compose down"
