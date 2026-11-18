/**
 * Local verification of superadmin-issued offline unlock approval JWTs.
 * The RSA public key is pinned into the bundle at build time; there is no
 * key material on the locked device that could mint an approval.
 */
import { OFFLINE_UNLOCK_PUBLIC_KEY } from './offlineUnlockKey.js';

const USED_KEY = 'sa_used_offline_unlock_jtis';

function b64urlToBytes(s: string): Uint8Array {
  const pad = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function decodeJson(s: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlToBytes(s))) as Record<string, unknown>;
}
function pemToDer(pem: string): Uint8Array {
  const body = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return b64urlToBytes(body.replace(/\+/g, '-').replace(/\//g, '_'));
}
async function sha256hex(value: string): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join('');
}
function usedJtis(): string[] {
  try { return JSON.parse(localStorage.getItem(USED_KEY) ?? '[]') as string[]; } catch { return []; }
}
function markJtiUsed(jti: string): void {
  const list = usedJtis();
  if (!list.includes(jti)) {
    list.push(jti);
    try { localStorage.setItem(USED_KEY, JSON.stringify(list.slice(-200))); } catch { /* ignore */ }
  }
}

/** Returns the JTI when the token is a valid, unused, device-bound approval. */
export async function verifyOfflineUnlockToken(
  token: string, deviceId: string, userId: string,
): Promise<string | null> {
  try {
    const parts = token.trim().split('.');
    if (parts.length !== 3) return null;
    const header = decodeJson(parts[0]!);
    if (header['alg'] !== 'RS256') return null;
    const key = await crypto.subtle.importKey(
      'spki', pemToDer(OFFLINE_UNLOCK_PUBLIC_KEY),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'],
    );
    const ok = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]!),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
    if (!ok) return null;
    const p = decodeJson(parts[1]!);
    if (p['iss'] !== 'secureauth:offline' || p['aud'] !== 'secureauth:local-admin') return null;
    if (p['scope'] !== 'offline:unlock') return null;
    if (typeof p['exp'] !== 'number' || p['exp'] * 1000 < Date.now()) return null;
    if (p['targetUserId'] !== userId) return null;
    const fp = await sha256hex(`secureauth-device:${deviceId}`);
    if (p['deviceFp'] !== fp) return null;
    const jti = typeof p['jti'] === 'string' ? p['jti'] : '';
    if (!jti || usedJtis().includes(jti)) return null;
    markJtiUsed(jti);
    return jti;
  } catch {
    return null;
  }
}
