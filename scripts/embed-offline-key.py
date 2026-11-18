#!/usr/bin/env python3
"""Embed the core's public offline-approval key into the UI bundle."""
import json, urllib.request, pathlib, sys

url = 'http://127.0.0.1:3001/api/admin/auth/offline-public-key'
with urllib.request.urlopen(url, timeout=10) as r:
    pem = json.loads(r.read().decode())['publicKeyPem']
assert pem.startswith('-----BEGIN PUBLIC KEY-----'), 'unexpected key format'
p = pathlib.Path('/opt/et-secure-auth/packages/ui/src/lib/offlineUnlockKey.ts')
p.write_text(
    '// Generated at build time by scripts/embed-offline-key.py — pinned public key.\n'
    '// Public material only; the private half never leaves the core server.\n'
    'export const OFFLINE_UNLOCK_PUBLIC_KEY = ' + json.dumps(pem) + ';\n'
)
print('embedded offline unlock public key (%d bytes)' % len(pem))
