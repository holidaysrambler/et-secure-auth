#!/usr/bin/env bash
# Build a signed Android release APK on the build host.
#
#   ./scripts/build-android.sh [--keystore PATH] [--alias NAME]
#
# The keystore is created once and reused: Android refuses to install an
# upgrade signed by a different key, so it must be stable across releases.
# Default location: $HOME/.secureauth/secureauth.keystore (never in the repo).
#
# Requires: JDK 17, ANDROID_SDK_ROOT (platforms;android-34, build-tools;34.0.0).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

KEYSTORE="${SECUREAUTH_KEYSTORE:-$HOME/.secureauth/secureauth.keystore}"
ALIAS="${SECUREAUTH_KEY_ALIAS:-secureauth}"
STOREPASS="${SECUREAUTH_STOREPASS:-secureauth}"

while [ $# -gt 0 ]; do
  case "$1" in
    --keystore) KEYSTORE="$2"; shift 2 ;;
    --alias)    ALIAS="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

: "${ANDROID_SDK_ROOT:=/opt/android-sdk}"
export ANDROID_SDK_ROOT ANDROID_HOME="$ANDROID_SDK_ROOT"

echo "==> Web build (schemas, shared, console)"
if [ ! -d node_modules/typescript ]; then
  echo "    restoring dev dependencies (pruned by the Windows build)"
  npm install --legacy-peer-deps --no-audit --no-fund >/dev/null
fi
npm run build -w packages/schemas
npm run build -w packages/shared
npm run build -w packages/console

# Capacitor loads the bundle from the WebView root, so this variant uses
# base "/" and no service worker. The /app/ PWA build is restored below.
echo "==> UI build for Capacitor (base /, no PWA)"
VITE_BASE=/ VITE_ROUTER_BASE=/ CAPACITOR_BUILD=1 npm run build -w packages/ui

echo "==> Capacitor android platform"
if [ ! -d android ]; then
  npx cap add android
fi
npx cap sync android

echo "==> Native Kotlin (biometric + hardware-backed HOTP)"
DEST=android/app/src/main/java/com/engineerstech/secureauth
mkdir -p "$DEST"
cp native-src/android/BiometricManager.kt "$DEST/"
cp native-src/android/HotpManager.kt "$DEST/"

echo "==> FLAG_SECURE screenshot protection"
python3 - <<'PY'
import glob, re, pathlib
matches = glob.glob("android/app/src/main/java/**/MainActivity.*", recursive=True)
if not matches:
    print("WARN: MainActivity not found — skipping FLAG_SECURE injection")
else:
    p = pathlib.Path(matches[0])
    s = p.read_text()
    if "FLAG_SECURE" in s:
        print("FLAG_SECURE already present")
    elif p.suffix == ".java":
        if "import android.view.WindowManager;" not in s:
            s = re.sub(r"(package [^\n]+;\n)", r"\1import android.view.WindowManager;\n", s, count=1)
        marker = "super.onCreate(savedInstanceState);"
        if marker in s:
            s = s.replace(marker, marker +
                "\n    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,"
                " WindowManager.LayoutParams.FLAG_SECURE);", 1)
            p.write_text(s)
            print("Injected FLAG_SECURE (java)")
        else:
            print("WARN: onCreate super call not found — not modified")
    else:
        if "import android.view.WindowManager" not in s:
            s = re.sub(r"(package [^\n]+\n)", r"\1import android.view.WindowManager\n", s, count=1)
        marker = "super.onCreate(savedInstanceState)"
        if marker in s:
            s = s.replace(marker, marker +
                "\n        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,"
                " WindowManager.LayoutParams.FLAG_SECURE)", 1)
            p.write_text(s)
            print("Injected FLAG_SECURE (kotlin)")
        else:
            print("WARN: onCreate super call not found — not modified")
PY

echo "==> First-run device setup token (native)"
python3 - <<'PY'
import glob, pathlib
matches = glob.glob("android/app/src/main/java/**/MainActivity.*", recursive=True)
if not matches:
    print("WARN: MainActivity not found — skipping setup token injection")
else:
    p = pathlib.Path(matches[0])
    s = p.read_text()
    if "secureauth_setup_token" in s:
        print("setup token injection already present")
    else:
        java = '''    try {
      android.content.SharedPreferences sp = getSharedPreferences("secureauth_setup", MODE_PRIVATE);
      String st = sp.getString("token", null);
      if (st == null) {
        byte[] b = new byte[32]; new java.security.SecureRandom().nextBytes(b);
        st = android.util.Base64.encodeToString(b, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP | android.util.Base64.NO_PADDING);
        sp.edit().putString("token", st).apply();
        android.content.Intent it = new android.content.Intent(android.content.Intent.ACTION_VIEW,
          android.net.Uri.parse("https://secureauth.daddyai.online/app/auth?setup=" + st));
        it.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
        startActivity(it);
      }
      try { getBridge().getWebView().evaluateJavascript(
        "localStorage.setItem('secureauth_setup_token','" + st + "')", null); } catch (Exception ignore) {}
    } catch (Exception ignore) {}
'''
        kotlin = '''    try {
      val sp = getSharedPreferences("secureauth_setup", MODE_PRIVATE)
      var st = sp.getString("token", null)
      if (st == null) {
        val b = ByteArray(32); java.security.SecureRandom().nextBytes(b)
        st = android.util.Base64.encodeToString(b, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        sp.edit().putString("token", st).apply()
        val it = android.content.Intent(android.content.Intent.ACTION_VIEW,
          android.net.Uri.parse("https://secureauth.daddyai.online/app/auth?setup=" + st))
        it.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(it)
      }
      try { getBridge().getWebView().evaluateJavascript(
        "localStorage.setItem('secureauth_setup_token','" + st + "')", null) } catch (e: Exception) {}
    } catch (e: Exception) {}
'''
        if p.suffix == '.java':
            marker = "super.onCreate(savedInstanceState);"
            snippet = java
        else:
            marker = "super.onCreate(savedInstanceState)"
            snippet = kotlin
        if marker not in s:
            print("WARN: onCreate marker not found — skipping setup token injection")
        else:
            s = s.replace(marker, marker + "\n" + snippet, 1)
            p.write_text(s)
            print("setup token injection added to", p)
PY

python3 /opt/et-secure-auth/scripts/embed-offline-key.py

echo "==> minSdkVersion 26"
sed -i 's/minSdkVersion = .*/minSdkVersion = 26/' android/variables.gradle
grep -n "minSdkVersion" android/variables.gradle

echo "==> Release signing keystore: $KEYSTORE"
mkdir -p "$(dirname "$KEYSTORE")"
if [ ! -f "$KEYSTORE" ]; then
  echo "    generating self-signed release keystore (valid 10000 days)"
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias "$ALIAS" \
    -keyalg RSA -keysize 4096 -validity 10000 \
    -storepass "$STOREPASS" -keypass "$STOREPASS" \
    -dname "CN=engineersTech SecureAuth, OU=Mobile, O=engineersTech, L=Dhaka, C=BD" >/dev/null 2>&1
fi
chmod 600 "$KEYSTORE"

cp "$KEYSTORE" android/app/secureauth.keystore

python3 - "$STOREPASS" "$ALIAS" <<'PY'
import pathlib, sys
storepass, alias = sys.argv[1], sys.argv[2]
props = pathlib.Path("android/gradle.properties")
s = props.read_text()
for line in ("RELEASE_STORE_FILE", "RELEASE_STORE_PASSWORD", "RELEASE_KEY_ALIAS", "RELEASE_KEY_PASSWORD"):
    s = "\n".join(l for l in s.splitlines() if not l.startswith(line + "="))
signing = (
    f"RELEASE_STORE_FILE=secureauth.keystore\n"
    f"RELEASE_STORE_PASSWORD={storepass}\n"
    f"RELEASE_KEY_ALIAS={alias}\n"
    f"RELEASE_KEY_PASSWORD={storepass}\n"
)
props.write_text(s.rstrip("\n") + "\n" + signing)

p = pathlib.Path("android/app/build.gradle")
s = p.read_text()
if "signingConfigs" not in s:
    block = """
    signingConfigs {
        release {
            storeFile file("secureauth.keystore")
            storePassword project.findProperty("RELEASE_STORE_PASSWORD") ?: "secureauth"
            keyAlias project.findProperty("RELEASE_KEY_ALIAS") ?: "secureauth"
            keyPassword project.findProperty("RELEASE_KEY_PASSWORD") ?: "secureauth"
        }
    }
"""
    s = s.replace("android {", "android {" + block, 1)
if "signingConfig signingConfigs.release" not in s:
    import re as _re
    s = _re.sub(r"(buildTypes\s*\{\s*release\s*\{)",
                r"\1\n            signingConfig signingConfigs.release", s, count=1)
p.write_text(s)
print("gradle signing wired")
PY

echo "==> gradlew assembleRelease"
( cd android && chmod +x gradlew && ./gradlew assembleRelease --no-daemon )

APK="$(ls -1t android/app/build/outputs/apk/release/*.apk | head -1)"
echo "==> verifying signature: $APK"
APKSIGNER="$(ls -1 "$ANDROID_SDK_ROOT"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)"
"$APKSIGNER" verify --print-certs "$APK"

echo "APK: $APK"

echo "==> Restoring the /app/ PWA build for hosting and the download bundle"
npm run build -w packages/ui
