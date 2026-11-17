#!/usr/bin/env bash
# Smoke-test a hosted SecureAuth deployment.
#
#   ./scripts/smoke.sh [BASE_URL]
#
# Defaults to https://secureauth.daddyai.online. Exits non-zero on the first
# failed check, so it can gate a deploy.
set -euo pipefail

BASE="${1:-https://secureauth.daddyai.online}"
fail=0

status() { # path expected-code [label]
  local path="$1" want="$2" label="${3:-$1}" code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 25 "$BASE$path" || true)"
  if [ "$code" = "$want" ]; then
    printf '  ok    %-34s %s\n' "$label" "$code"
  else
    printf '  FAIL  %-34s %s (want %s)\n' "$label" "$code" "$want"
    fail=1
  fi
}

head_status() { # path expected-code [label] — for large artifacts
  local path="$1" want="$2" label="${3:-$1}" code
  code="$(curl -sI -o /dev/null -w '%{http_code}' --max-time 25 "$BASE$path" || true)"
  if [ "$code" = "$want" ]; then
    printf '  ok    %-34s %s\n' "$label" "$code"
  else
    printf '  FAIL  %-34s %s (want %s)\n' "$label" "$code" "$want"
    fail=1
  fi
}

echo "==> $BASE"
echo "pages"
status /                 200 "landing"
status /manual.html      200 "manual"
status /styles.css       200 "landing stylesheet"
status /app/             200 "PWA shell"
status /app/sign-in      200 "SPA deep link"
status /app/sw.js        200 "service worker"
status /console/         200 "admin console"

echo "api"
status /health           200 "core health"
status /oidc/jwks        200 "jwks"
status /oidc/.well-known/openid-configuration 200 "OIDC discovery"

echo "downloads"
status /downloads/latest.json 200 "release manifest"

manifest="$(curl -s --max-time 25 "$BASE/downloads/latest.json")"
if [ -z "$manifest" ]; then
  echo "  FAIL  release manifest is empty"; fail=1
else
  names="$(printf '%s' "$manifest" | python3 -c 'import json,sys; print(" ".join(f["name"] for f in json.load(sys.stdin)["files"]))')"
  for name in $names; do
    head_status "/downloads/$name" 200 "download $name"
  done
  version="$(printf '%s' "$manifest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')"
  echo "  ok    manifest version $version"
fi

echo "headers"
ctype="$(curl -s -o /dev/null -w '%{content_type}' --max-time 25 "$BASE/app/manifest.webmanifest")"
case "$ctype" in
  application/manifest+json*) echo "  ok    manifest content-type $ctype" ;;
  *) echo "  FAIL  manifest content-type $ctype"; fail=1 ;;
esac

issuer="$(curl -s --max-time 25 "$BASE/oidc/.well-known/openid-configuration" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["issuer"])' 2>/dev/null || true)"
if [ "$issuer" = "$BASE" ]; then
  echo "  ok    OIDC issuer $issuer"
else
  echo "  FAIL  OIDC issuer '$issuer' (want $BASE)"; fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "smoke test FAILED"
  exit 1
fi
echo "smoke test passed"
