#!/usr/bin/env bash
# Assemble the public download bundle served from /downloads.
#
#   ./scripts/build-downloads.sh [--skip-windows] [--skip-apk]
#
# Inputs (produced by the platform builds):
#   dist-electron/SecureAuth-Setup-*.exe
#   android/app/build/outputs/apk/release/app-release.apk
#   packages/ui/dist/                      (PWA build, base /app/)
#
# Output: downloads/ with stable aliases, the one-click archive, SHA-256 sums
# and latest.json used by the landing page.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SKIP_WINDOWS=0
SKIP_APK=0
for arg in "$@"; do
  case "$arg" in
    --skip-windows) SKIP_WINDOWS=1 ;;
    --skip-apk)     SKIP_APK=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

VERSION="$(python3 -c "import json;print(json.load(open('package.json'))['version'])")"
OUT="$ROOT/downloads"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$OUT"
rm -f "$OUT"/*.exe "$OUT"/*.apk "$OUT"/*.zip "$OUT"/latest.json "$OUT"/SHA256SUMS.txt

have() { [ -f "$1" ]; }

# ── Windows installer ─────────────────────────────────────────
WIN_SRC="$(ls -1t dist-electron/SecureAuth-Setup-*.exe 2>/dev/null | head -1 || true)"
WIN_NAME=""
if [ "$SKIP_WINDOWS" -eq 0 ]; then
  if [ -z "$WIN_SRC" ]; then
    echo "ERROR: no dist-electron/SecureAuth-Setup-*.exe — run the Windows build first" >&2
    exit 1
  fi
  WIN_NAME="SecureAuth-Setup-${VERSION}.exe"
  cp "$WIN_SRC" "$STAGE/$WIN_NAME"
  cp "$WIN_SRC" "$STAGE/SecureAuth-Setup.exe"
  echo "windows: $WIN_NAME"
else
  echo "windows: skipped"
fi

# ── Android APK ───────────────────────────────────────────────
APK_SRC="$(ls -1t android/app/build/outputs/apk/release/*.apk 2>/dev/null | head -1 || true)"
APK_NAME=""
if [ "$SKIP_APK" -eq 0 ]; then
  if [ -z "$APK_SRC" ]; then
    echo "ERROR: no release APK — run the Android build first" >&2
    exit 1
  fi
  APK_NAME="SecureAuth-${VERSION}.apk"
  cp "$APK_SRC" "$STAGE/$APK_NAME"
  cp "$APK_SRC" "$STAGE/SecureAuth.apk"
  echo "android: $APK_NAME"
else
  echo "android: skipped"
fi

# ── PWA bundle ────────────────────────────────────────────────
if [ ! -f packages/ui/dist/index.html ]; then
  echo "ERROR: packages/ui/dist is missing — build the UI first" >&2
  exit 1
fi
PWA_NAME="SecureAuth-PWA-${VERSION}.zip"
( cd packages/ui/dist && zip -qr "$STAGE/$PWA_NAME" . -x '*.map' )
cp "$STAGE/$PWA_NAME" "$STAGE/SecureAuth-PWA.zip"
echo "pwa: $PWA_NAME"

# ── Chrome extension (unpacked; signed CRX needs a Chrome key) ──
EXT_NAME="SecureAuth-Extension-${VERSION}.zip"
( cd "$ROOT/extension" && zip -qr "$STAGE/$EXT_NAME" . )
cp "$STAGE/$EXT_NAME" "$STAGE/SecureAuth-Extension.zip"
echo "extension: $EXT_NAME"

# ── Docs ──────────────────────────────────────────────────────
cp landing/manual.html "$STAGE/INSTALL.html"
cp landing/styles.css "$STAGE/styles.css"
{
  echo "SecureAuth ${VERSION} — installation"
  echo
  echo "Windows 10/11: run SecureAuth-Setup.exe as administrator. Accept the UAC"
  echo "prompt: the installer needs elevation to install for all users and to"
  echo "register the SecureAuthCore Windows service. Full instructions: INSTALL.html"
  echo
  echo "Android: install SecureAuth-${VERSION}.apk (allow installs from your browser)."
  echo "PWA: serve SecureAuth-PWA-${VERSION}.zip over HTTPS at /app/ or use the hosted app."
  echo
  echo "Verify downloads with SHA256SUMS.txt (sha256sum -c SHA256SUMS.txt)."
} > "$STAGE/README.txt"

# ── One-click bundle ──────────────────────────────────────────
BUNDLE="SecureAuth-All.zip"
( cd "$STAGE" && zip -qr "$OUT/$BUNDLE" . -x "$BUNDLE" )
echo "bundle: $BUNDLE"

# ── Stable aliases + checksums + manifest ────────────────────
for f in "$STAGE"/SecureAuth* "$STAGE"/INSTALL.html "$STAGE"/README.txt; do
  cp "$f" "$OUT/"
done
( cd "$OUT" && sha256sum ./* > SHA256SUMS.txt )

python3 - "$OUT" "$VERSION" <<'PY'
import hashlib, json, os, sys, time
out, version = sys.argv[1], sys.argv[2]
files = []
for name in sorted(os.listdir(out)):
    if name in {'latest.json'}:
        continue
    p = os.path.join(out, name)
    if not os.path.isfile(p):
        continue
    h = hashlib.sha256()
    with open(p, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    files.append({'name': name, 'size': os.path.getsize(p), 'sha256': h.hexdigest()})
manifest = {
    'version': version,
    'builtAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    'files': files,
}
with open(os.path.join(out, 'latest.json'), 'w') as fh:
    json.dump(manifest, fh, indent=2)
    fh.write('\n')
print(f"manifest: {len(files)} files")
PY

echo "done: $OUT"
ls -la "$OUT" | head -20
