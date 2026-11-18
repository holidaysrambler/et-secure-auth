/**
 * Native first-run device activation helpers.
 *
 * The installed app generates a random setup token, keeps it locally (the
 * Electron main process stores it encrypted in userData; the Android shell
 * stores it in app-private prefs and seeds WebView localStorage), then opens
 * the hosted activation page. Once the person signs in there, the token is
 * claimed server-side and this module flips the local "activated" flag.
 */
import { apiUrl } from './connection.js';

const SETUP_KEY   = 'secureauth_setup_token';
const CLAIMED_KEY = 'secureauth_setup_claimed';

interface ElectronSetupApi {
  getSetupToken(): Promise<string | null>;
  openSetupUrl(url: string): Promise<boolean>;
}

function electron(): ElectronSetupApi | null {
  const api = (window as unknown as { electronAPI?: Partial<ElectronSetupApi> }).electronAPI;
  if (api && typeof api.getSetupToken === 'function' && typeof api.openSetupUrl === 'function') {
    return api as ElectronSetupApi;
  }
  return null;
}

export function isNativeShell(): boolean {
  if (electron()) return true;
  const cap = (globalThis as unknown as {
    Capacitor?: { isNativePlatform?: () => boolean };
  }).Capacitor;
  return !!cap?.isNativePlatform?.();
}

function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Returns the local setup token and whether this call created it. */
export async function getLocalSetupToken(): Promise<{ token: string; isNew: boolean }> {
  const e = electron();
  if (e) {
    try {
      const native = await e.getSetupToken();
      if (native) return { token: native, isNew: false };
    } catch { /* fall through */ }
  }
  const existing = localStorage.getItem(SETUP_KEY);
  if (existing) return { token: existing, isNew: false };
  const token = randomToken();
  localStorage.setItem(SETUP_KEY, token);
  return { token, isNew: true };
}

/** Open the hosted activation URL in the system browser (or a new tab as fallback). */
export async function openActivationUrl(token: string): Promise<void> {
  const url = `https://secureauth.daddyai.online/app/auth?setup=${encodeURIComponent(token)}`;
  const e = electron();
  if (e) {
    try { if (await e.openSetupUrl(url)) return; } catch { /* fall through */ }
  }
  try {
    const opened = window.open(url, '_system') ?? window.open(url, '_blank');
    if (!opened) window.location.href = url;
  } catch {
    window.location.href = url;
  }
}

export async function registerSetupToken(token: string, deviceLabel?: string): Promise<void> {
  try {
    await fetch(apiUrl('/api/experience/device/setup'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ setupToken: token, deviceLabel: deviceLabel ?? navigator.userAgent.slice(0, 128) }),
      signal: AbortSignal.timeout(6000),
    });
  } catch { /* offline: claim page registers it when the user signs in */ }
}

export async function isClaimed(token: string): Promise<boolean> {
  try {
    const res = await fetch(apiUrl(`/api/experience/device/status?token=${encodeURIComponent(token)}`), {
      signal: AbortSignal.timeout(6000),
      cache: 'no-store',
    });
    if (!res.ok) return false;
    const data = await res.json() as { claimed?: boolean };
    return data.claimed === true;
  } catch { return false; }
}

export function locallyClaimed(): boolean {
  return localStorage.getItem(CLAIMED_KEY) === '1';
}
export function markLocallyClaimed(): void {
  localStorage.setItem(CLAIMED_KEY, '1');
}
