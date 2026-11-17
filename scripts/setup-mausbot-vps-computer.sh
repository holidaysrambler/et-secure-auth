#!/usr/bin/env bash
# Set up this Linux VPS as OpenMausBot's "Bring Your Own VPS" computer backend,
# per https://docs.openmausbot.com/docs/computers/byo-vps
#
# OpenMausBot itself already runs headless on this VPS (:8765, Node 24). The BYO
# setup gives each bot its own managed Cua desktop container, reached by Docker's
# SSH transport through the alias "mausbot-vps" (pointing back at this machine).
#
# PREREQUISITES: x86_64 Linux, sshd running, sudo. The fresh dedicated SSH key is
# passphrase-free (necessary for non-interactive docker-over-SSH); it is only
# authorized to loopback on this dedicated VPS.
set -euo pipefail

ALIAS=mausbot-vps
KEY="$HOME/.ssh/mausbot_vps_ed25519"
DATA=/var/www/openmausbot/data

echo "==> 1. Dedicated SSH key + authorized_keys"
[ -f "$KEY" ] || ssh-keygen -t ed25519 -N "" -f "$KEY" -C "mausbot-vps-computer"
grep -qF "$(cat "$KEY.pub")" "$HOME/.ssh/authorized_keys" \
  || cat "$KEY.pub" >> "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"

echo "==> 2. SSH alias in ~/.ssh/config"
python3 - "$ALIAS" "$KEY" <<'PY'
import sys, os
alias, key = sys.argv[1], sys.argv[2]
p = os.path.expanduser("~/.ssh/config")
block = f"""
Host {alias}
  HostName 127.0.0.1
  User {os.environ.get('USER','reeha')}
  IdentityFile {key}
  IdentitiesOnly yes
  ControlMaster auto
  ControlPath ~/.ssh/cm-%r@%h-%p
  ControlPersist 60m
  ServerAliveInterval 15
  ServerAliveCountMax 3
  ConnectTimeout 10
"""
try:
    c = open(p).read()
except FileNotFoundError:
    c = ""
if f"Host {alias}" not in c:
    with open(p, "a") as f:
        f.write(("\n" if c else "") + block)
    print("alias written")
else:
    print("alias already present")
PY
chmod 600 "$HOME/.ssh/config"

echo "==> 3. Verify host key by hand (accept-new on first connect)"
ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes "$ALIAS" "echo SSH_OK"

echo "==> 4. Install Docker (client + daemon) if missing"
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io
fi
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"

echo "==> 5. Drop stale ControlMaster connection (group change needs a fresh one)"
ssh -O exit "$ALIAS" 2>/dev/null || true
sleep 1

echo "==> 6. Verify docker-over-SSH (the exact check the docs require)"
docker -H "ssh://$ALIAS" info | grep -E "Server Version|Storage Driver"

echo "==> 7. Stop MausBot, then apply config fragments"
pm2 stop openmausbot >/dev/null 2>&1 || true
python3 - "$ALIAS" "$DATA" <<'PY'
import json, sys
alias, data = sys.argv[1], sys.argv[2]
cp = f"{data}/config.json"
c = json.load(open(cp))
c["vps"] = {"sshAlias": alias}
with open(cp, "w") as f:
    json.dump(c, f, indent=2)
bp = f"{data}/bots.json"
b = json.load(open(bp))
for bot in b:
    bot["computer"] = "cloud"          # explicit cloud selection provisions/starts container
    bot["cloudBackend"] = "vps"        # use SSH/Docker server, not Boat
    bot["vpsAlias"] = alias
    bot["autoStartVps"] = False        # not needed for explicit cloud; set true for Auto
with open(bp, "w") as f:
    json.dump(b, f, indent=2)
print("config + bots updated for BYO-VPS")
PY

echo "==> 8. Restart MausBot and verify inventory"
pm2 start openmausbot >/dev/null 2>&1 || true
sleep 2
curl -fsS https://daddyai.online/api/computers/vps
echo
echo "BYO-VPS computer setup complete."
echo "NOTE: docker-group membership is root-equivalent — this VPS is dedicated."
