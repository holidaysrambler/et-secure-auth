#!/usr/bin/env bash
# deploy-to-vps.sh
# Deploys SecureAuth to wearimpressive-vps (100.124.118.90) via Tailscale SSH.
# Run from any device on the same Tailscale network.
# Usage: bash .github/scripts/deploy-to-vps.sh

set -e

VPS="100.124.118.90"
VPS_PASS="${VPS_PASS:-}"
GH_TOKEN=$(gh auth token --hostname github.com --user tukitattu 2>/dev/null \
           || gh auth token 2>/dev/null)
REPO="https://tukitattu:${GH_TOKEN}@github.com/tukitattu/et-secure-auth.git"

echo "┌─────────────────────────────────────────────┐"
echo "│  SecureAuth → Tailscale VPS Deploy          │"
echo "│  Target: root@${VPS}         │"
echo "└─────────────────────────────────────────────┘"

sshpass -p "${VPS_PASS}" ssh \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=30 \
  root@${VPS} bash -s << ENDSSH
set -e

echo "--- [\$(date -u +%H:%M:%SZ)] Starting deploy ---"

# Clone or update
if [ -d /opt/et-secure-auth/.git ]; then
  cd /opt/et-secure-auth
  git remote set-url origin "${REPO}"
  git fetch origin --quiet
  git reset --hard origin/main
else
  git clone "${REPO}" /opt/et-secure-auth
  cd /opt/et-secure-auth
fi

COMMIT=\$(git log -1 --oneline)
echo "--- Code: \${COMMIT} ---"

# Ensure node 20+
NODE_VER=\$(node --version 2>/dev/null | cut -d. -f1 | tr -d 'v' || echo 0)
if [ "\$NODE_VER" -lt 20 ]; then
  echo "Installing Node 20..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs -qq
fi

# Install deps
npm install --omit=dev --legacy-peer-deps 2>/dev/null || npm install --omit=dev

# Create .env if missing
if [ ! -f /opt/et-secure-auth/.env ]; then
  cp /opt/et-secure-auth/.env.example /opt/et-secure-auth/.env
  echo "⚠  Created .env from example — configure DB at /opt/et-secure-auth/.env"
fi

# Run migrations if DB is configured
if grep -q "^DATABASE_URL=postgres" /opt/et-secure-auth/.env 2>/dev/null; then
  cd /opt/et-secure-auth && npm run db:migrate && echo "✓ Migrations applied"
else
  echo "⚠  DATABASE_URL not set — skipping migrations"
fi

# Restart service
if systemctl is-active secureauth-core &>/dev/null; then
  systemctl restart secureauth-core
  echo "✓ Service restarted"
else
  echo "ℹ  No systemd service. Start with:"
  echo "   cd /opt/et-secure-auth && node packages/core/dist/index.js"
fi

# Log the deploy
mkdir -p /opt/et-secure-auth/logs
echo "{\"event\":\"deploy\",\"source\":\"tailscale-direct\",\"commit\":\"\$(git rev-parse HEAD)\",\"time\":\"\$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}" \
  >> /opt/et-secure-auth/logs/deploy.log

echo ""
echo "✅ Deploy complete: \${COMMIT}"
ENDSSH

echo ""
echo "✅ Done. VPS: root@${VPS} | /opt/et-secure-auth"
