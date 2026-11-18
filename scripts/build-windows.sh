#!/usr/bin/env bash
# Build the signed Windows installer (NSIS, per-machine, UAC + SecureAuthCore service).
#
#   ./scripts/build-windows.sh [--no-prune] [--no-sign]
#
# Prerequisites on the build host:
#   - wine64 (electron-builder uses it to drive signtool / NSIS helpers)
#   - osslsigncode (Linux signing)
#   - electron/ dependencies installed (npm install inside electron/)
#
# Artifacts: dist-electron/SecureAuth-Setup-<version>.exe
#
# Signing is self-signed: the PFX is generated once at
# electron/cert.pfx (git-ignored) and its password lives in
# $SECUREAUTH_PFX_PASSWORD (default "secureauth-selfsigned").
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(python3 -c "import json;print(json.load(open('package.json'))['version'])")"
PFX="$ROOT/electron/cert.pfx"
PFX_PASS="${SECUREAUTH_PFX_PASSWORD:-secureauth-selfsigned}"
PRUNE=1
SIGN=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-prune) PRUNE=0; shift ;;
    --no-sign)  SIGN=0; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# A previous run prunes dev dependencies to keep the installer small; restore
# them before building again.
if [ ! -d node_modules/typescript ]; then
  echo "==> restoring dev dependencies (pruned by a previous run)"
  npm install --legacy-peer-deps --no-audit --no-fund >/dev/null
fi

echo "==> Web + core build"
python3 "$ROOT/scripts/embed-offline-key.py"
npm run build

echo "==> Electron TypeScript"
( cd electron && npx tsc -p tsconfig.json )

echo "==> Windows service payload (WinSW + node.exe)"
mkdir -p electron/service/node
if [ ! -f electron/service/node/node.exe ]; then
  NODE_VER="${SECUREAUTH_SERVICE_NODE:-22.14.0}"
  curl -sSL -o /tmp/node-win.zip "https://nodejs.org/dist/v$NODE_VER/node-v$NODE_VER-win-x64.zip"
  unzip -o -j /tmp/node-win.zip "node-v$NODE_VER-win-x64/node.exe" -d electron/service/node >/dev/null
  rm -f /tmp/node-win.zip
fi
if [ ! -f electron/service/SecureAuthCore.exe ]; then
  curl -sSL -o electron/service/SecureAuthCore.exe \
    https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe
fi
ls -l electron/service electron/service/node

if [ "$SIGN" -eq 1 ] && [ ! -f "$PFX" ]; then
  echo "==> Self-signed code-signing certificate"
  tmp="$(mktemp -d)"
  openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
    -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
    -subj "/C=BD/O=engineersTech/CN=engineersTech SecureAuth/emailAddress=build@engineerstech.local" \
    -addext "keyUsage=digitalSignature" -addext "extendedKeyUsage=codeSigning" >/dev/null 2>&1
  openssl pkcs12 -export -out "$PFX" -inkey "$tmp/key.pem" -in "$tmp/cert.pem" \
    -passout "pass:$PFX_PASS" -name "engineersTech SecureAuth"
  rm -rf "$tmp"
fi

if [ "$PRUNE" -eq 1 ]; then
  echo "==> Pruning dev dependencies from the packaged node_modules"
  # The installer ships node_modules as an extra resource. Electron, vite and
  # TypeScript are build-time only and would add ~450 MB.
  npm prune --omit=dev --no-audit --no-fund >/dev/null
  # electron-builder copies symlinks as symlinks; replace the workspace links
  # with real directories so @secure-auth/* survives the copy.
  for pkg in schemas shared; do
    link="node_modules/@secure-auth/$pkg"
    if [ -L "$link" ]; then
      real="$(readlink -f "$link")"
      rm -f "$link"
      mkdir -p "$link"
      cp -a "$real/dist" "$link/dist"
      cp -a "$real/package.json" "$link/package.json"
    fi
  done
fi

echo "==> electron-builder (win x64, NSIS)"
cd electron
if [ "$SIGN" -eq 1 ]; then
  export CSC_LINK="$PFX"
  export CSC_KEY_PASSWORD="$PFX_PASS"
else
  export CSC_IDENTITY_AUTO_DISCOVERY=false
fi
export WINEDEBUG=-all
npx electron-builder --win --x64 --publish never

cd "$ROOT"
ls -lh dist-electron/*.exe

echo "==> Smoke-testing packaged core (module resolution)"
(
  cd dist-electron/win-unpacked/resources/app/packages/core
  DATABASE_URL="postgres://smoke:smoke@127.0.0.1:5432/smoke" PORT=3999 NODE_ENV=production \
    timeout 15 node dist/index.js > /tmp/core-smoke.log 2>&1 || true
)
if grep -q "SecureAuth" /tmp/core-smoke.log; then
  echo "core boot ok"
else
  echo "ERROR: packaged core failed to boot" >&2
  tail -20 /tmp/core-smoke.log >&2
  exit 1
fi

if [ "$SIGN" -eq 1 ]; then
  echo "==> Verifying signature against the generated certificate"
  cert="$(mktemp --suffix=.pem)"
  openssl pkcs12 -in "$PFX" -nokeys -passin "pass:$PFX_PASS" 2>/dev/null > "$cert"
  osslsigncode verify -in "dist-electron/SecureAuth-Setup-$VERSION.exe" -CAfile "$cert" 2>&1 | tail -12 || true
  rm -f "$cert"
fi
