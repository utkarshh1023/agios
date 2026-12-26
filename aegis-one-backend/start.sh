#!/bin/sh
# Starts AEGIS ONE with Docker. The first start makes .env with random secrets and takes several minutes.
set -eu
cd "$(dirname "$0")"
[ -d ../aegis-one-frontend ] || { echo "The folder aegis-one-frontend must be next to this one."; exit 1; }
if [ ! -f .env ]; then
  umask 077
  { sed 's/[[:space:]]*#.*//; /^$/d' .env.example; for k in POSTGRES_PASSWORD OWNER_DB_PASSWORD APP_DB_PASSWORD DETECT_DB_PASSWORD CORE_REDIS_PASSWORD WORKER_REDIS_PASSWORD SCANNER_REDIS_PASSWORD CLOUD_REDIS_PASSWORD JWT_SECRET ENCRYPTION_KEY SCAN_SIGNING_KEY CLOUD_SIGNING_KEY INTERNAL_TOKEN GRAFANA_PASSWORD; do echo "$k=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"; done; } > .env.new
  mv .env.new .env
  echo "Made .env with new secrets. Keep a copy: without it, the data cannot be read."
fi
profiles=""; grep -q '^MAIL_HOST=mail$' .env && profiles="--profile mail"
docker compose $profiles up -d --build
echo "Open $(sed -n 's/^PUBLIC_URL=//p' .env)   Mails arrive at http://localhost:8026 until you set a real mail server."
