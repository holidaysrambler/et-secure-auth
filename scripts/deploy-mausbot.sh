#!/usr/bin/env bash
# Deploy OpenMausBot backend + nginx routing on the VPS.
#
# OpenMausBot is a SEPARATE app from SecureAuth:
#   - SecureAuth  -> secureauth.daddyai.online (this repo, core on :3001)
#   - MausBot PWA -> daddyai.online/mausbot/   (static dist on this VPS)
#   - MausBot API -> OpenMausBot server on :8765, driven by urai-router (:8792)
#
# The MausBot PWA calls same-origin /api/* and /.well-known/openmausbot/*.
# nginx routes those to the OpenMausBot server, which uses the OpenAI-compatible
# engine (OPENAI_COMPAT_URL) pointing at urai-router. Ollama on :11434 is
# auto-discovered. No MausBot routes live in the SecureAuth nginx site.
#
# Run on the VPS (via .vpsrun) with the working dir at /var/www/openmausbot/src.
set -euo pipefail

OMB_SRC=/var/www/openmausbot/src
OMB_DATA=/var/www/openmausbot/data
OMB_PORT=8765
# Node 24 is required (the server imports node:sqlite, absent in Node 20).
NODE24=/opt/node24/bin/node
# urai-router exposes an OpenAI-compatible API on :8792/v1.
URAI_URL=http://127.0.0.1:8792/v1

echo "==> Building the OpenMausBot server bundle (Node 20 build toolchain ok)"
cd "$OMB_SRC"
pnpm build:server

echo "==> (Re)starting the OpenMausBot backend under pm2"
mkdir -p "$OMB_DATA"
pm2 delete openmausbot >/dev/null 2>&1 || true
OMB_PORT=$OMB_PORT \
OMB_DATA_DIR=$OMB_DATA \
OMB_STATIC_DIR=$OMB_SRC/dist \
OMB_PUBLIC_URL=https://daddyai.online/mausbot/ \
OPENAI_COMPAT_URL=$URAI_URL \
OPENAI_COMPAT_API_KEY=sk-local \
OPENAI_COMPAT_MODEL=auto \
pm2 start "$NODE24" --name openmausbot -- \
  dist-server/openmausbot.js serve --port "$OMB_PORT" --no-pair

echo "==> Installing nginx configs"
# daddyai host: MausBot PWA + backend API routing (kept separate from SecureAuth)
sudo cp infra/nginx/daddyai.conf /etc/nginx/sites-enabled/daddyai
# secureauth host: SecureAuth only (no MausBot routes)
sudo cp infra/nginx/secureauth.conf /etc/nginx/sites-available/secureauth
sudo nginx -t
sudo nginx -s reload

echo "==> Point every bot at urai-router (openaiCompat / auto)"
# Persisted in OMB_DATA_DIR/bots.json; re-applied so a fresh data dir also uses
# urai-router for AI tokens instead of the default "kiro" engine.
if [ -f "$OMB_DATA/bots.json" ]; then
  BOT_IDS=$(python3 -c "import json;print(' '.join(b['id'] for b in json.load(open('$OMB_DATA/bots.json'))))")
  for bid in $BOT_IDS; do
    curl -fsS -X PATCH "https://daddyai.online/api/bots/$bid" \
      -H "Content-Type: application/json" \
      -d '{"modelSelection":{"instanceId":"openaiCompat","model":"auto"}}' >/dev/null \
      && echo "  bot $bid -> openaiCompat/auto"
  done
fi

echo "==> Verifying"
sleep 2
curl -fsS https://daddyai.online/api/auth/session
echo
curl -fsS https://daddyai.online/.well-known/openmausbot/environment | head -c 200
echo
pm2 save
echo "MausBot deploy complete."
