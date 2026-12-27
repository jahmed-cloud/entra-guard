#!/usr/bin/env bash
# Sets EntraGuard up on a fresh Ubuntu VM. Run once by azuredeploy.json, which
# first writes /opt/entra-guard/params (base64 values, mode 0600).
# Log on the VM: /var/log/cloud-init-output.log
set -euo pipefail
umask 077

DIR=${EG_DIR:-/opt/entra-guard}
RAW=${EG_RAW:-https://raw.githubusercontent.com/jahmed-cloud/entra-guard/main}
cd "$DIR"

param() { sed -n "s/^$1=//p" params | base64 -d; }
TENANT=$(param TENANT); CLIENT_ID=$(param CLIENT_ID); CLIENT_SECRET=$(param CLIENT_SECRET)
ADMIN_PASSWORD=$(param ADMIN_PASSWORD); DOMAIN=$(param DOMAIN); VERSION=$(param VERSION)

# Values are single-quoted in .env so Compose takes "$" and "#" literally.
case "$CLIENT_SECRET$ADMIN_PASSWORD" in *"'"*) echo "Secrets must not contain a single quote" >&2; exit 1;; esac

if [ -z "${EG_SKIP_DOCKER:-}" ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o Acquire::Retries=5 update
  apt-get -o Acquire::Retries=5 install -y docker.io docker-compose-v2 openssl curl
  systemctl enable --now docker
fi

[ -f docker-compose.yml ] || curl -fsSL --retry 5 -o docker-compose.yml "$RAW/docker-compose.example.yml"

# Never regenerate .env: a new POSTGRES_PASSWORD would lock out the database.
if [ ! -f .env ]; then
  cat > .env <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
SECRET_KEY=$(openssl rand -hex 32)
AUTH_ENABLED=true
LOCAL_ADMIN_USERNAME=admin
LOCAL_ADMIN_PASSWORD='$ADMIN_PASSWORD'
AZURE_TENANT_ID='$TENANT'
AZURE_CLIENT_ID='$CLIENT_ID'
AZURE_CLIENT_SECRET='$CLIENT_SECRET'
APP_BASE_URL=https://$DOMAIN
EG_VERSION=$VERSION
PORT=127.0.0.1:3000
ENV
fi

# Caddy gets and renews the HTTPS certificate. It talks to the API directly so
# the login rate limiter sees each visitor's own address.
cat > Caddyfile <<CADDY
$DOMAIN {
	handle /api/* {
		reverse_proxy api:8000 {
			header_up X-Real-IP {remote_host}
		}
	}
	handle {
		reverse_proxy ui:80
	}
}
CADDY
chmod 644 Caddyfile

cat > docker-compose.override.yml <<'YML'
services:
  caddy:
    image: caddy:2-alpine
    container_name: entra-guard-caddy
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    ports: ["80:80", "443:443"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
    depends_on: [ui, api]
    networks: [external]
volumes:
  caddy_data:
  caddy_config:
YML

if [ -z "${EG_SKIP_START:-}" ]; then
  docker compose pull
  docker compose up -d
fi
rm -f params
echo "EntraGuard is starting at https://$DOMAIN"
