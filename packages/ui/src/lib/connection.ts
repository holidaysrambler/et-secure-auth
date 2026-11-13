/**
 * SecureAuth — Connection Manager
 *
 * Detects online/offline status of the auth server.
 * Provides role-aware offline prompt logic.
 * Queues offline audit entries for sync when connectivity returns.
 */

export type ConnectionStatus = 'online' | 'offline' | 'checking';

export interface ServerConfig {
  baseUrl: string;
  // Stored in localStorage so each device remembers its server
}

const STORAGE_KEY = 'sa_server_config';

export function getServerConfig(): ServerConfig {
  const stored = localStorage.getItem(STORAGE_KEY);
  if (stored) {
    try { return JSON.parse(stored) as ServerConfig; } catch { /* fall through */ }
  }
  // Default: same origin (works when served from VPS directly)
  return { baseUrl: window.location.origin };
}

export function setServerConfig(config: ServerConfig): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
}

/** Check if the auth server is reachable */
export async function checkServerStatus(baseUrl?: string): Promise<ConnectionStatus> {
  const url = baseUrl ?? getServerConfig().baseUrl;
  try {
    const res = await fetch(`${url}/health`, {
      signal: AbortSignal.timeout(3000),
      headers: { 'Content-Type': 'application/json' },
    });
    if (res.ok) {
      const data = await res.json() as { status?: string };
      return data.status === 'ok' ? 'online' : 'offline';
    }
    return 'offline';
  } catch {
    return 'offline';
  }
}

/** Get the API base URL for fetch calls */
export function apiUrl(path: string): string {
  const config = getServerConfig();
  // If the path is already absolute, use as-is
  if (path.startsWith('http')) return path;
  // Otherwise prepend the server base URL
  return `${config.baseUrl}${path}`;
}

// ── Role-aware offline auth methods ──────────────────────────

export type UserRole = 'superadmin' | 'admin' | 'user';

export interface OfflineAuthMethod {
  id: string;
  label: string;
  icon: string;
  description: string;
  available: boolean;
}

/**
 * Determine which offline auth methods are available for a given role.
 * The device must have the method enrolled locally (biometric key in OS keychain,
 * USB key file, or TOTP secret in authenticator app).
 */
export function getOfflineAuthMethods(role: UserRole): OfflineAuthMethod[] {
  const isAdmin = role === 'superadmin' || role === 'admin';

  const methods: OfflineAuthMethod[] = [
    {
      id: 'biometric',
      label: isAdmin ? 'Biometric (Windows Hello / Touch ID / Fingerprint)' : 'Biometric',
      icon: '👆',
      description: 'Use your device biometric to sign in offline',
      available: !!localStorage.getItem('secureauth_device_id'),
    },
    {
      id: 'usb_key',
      label: 'USB Encryption Key',
      icon: '🗝',
      description: 'Insert your USB drive with the encryption key file',
      available: true, // USB can be inserted at any time
    },
    {
      id: 'totp',
      label: 'Authenticator App (TOTP)',
      icon: '🔐',
      description: 'Enter a 6-digit code from your authenticator app',
      available: true, // TOTP works offline (time-based, no server needed)
    },
  ];

  // Admins get USB key + biometric + TOTP
  // Regular users get TOTP + backup codes
  if (!isAdmin) {
    methods.push({
      id: 'backup_code',
      label: 'Backup Code',
      icon: '🗝',
      description: 'Enter one of your saved backup codes',
      available: true,
    });
  }

  return methods.filter(m => m.available);
}

// ── Offline audit queue ──────────────────────────────────────

const OFFLINE_QUEUE_KEY = 'sa_offline_audit_queue';

export interface OfflineAuditEntry {
  id: string;
  event: string;
  timestamp: string;
  payload: Record<string, unknown>;
  synced: boolean;
}

export function getOfflineQueue(): OfflineAuditEntry[] {
  try {
    return JSON.parse(localStorage.getItem(OFFLINE_QUEUE_KEY) ?? '[]') as OfflineAuditEntry[];
  } catch { return []; }
}

export function addOfflineAuditEntry(event: string, payload: Record<string, unknown> = {}): void {
  const queue = getOfflineQueue();
  queue.push({
    id: crypto.randomUUID(),
    event,
    timestamp: new Date().toISOString(),
    payload,
    synced: false,
  });
  localStorage.setItem(OFFLINE_QUEUE_KEY, JSON.stringify(queue));
}

export async function syncOfflineAuditQueue(): Promise<number> {
  const queue = getOfflineQueue();
  const unsynced = queue.filter(e => !e.synced);
  if (unsynced.length === 0) return 0;

  try {
    const config = getServerConfig();
    const token = localStorage.getItem('sa_admin_token') ?? '';
    const res = await fetch(`${config.baseUrl}/api/audit/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ entries: unsynced }),
      signal: AbortSignal.timeout(5000),
    });

    if (res.ok) {
      const updated = queue.map(e => ({ ...e, synced: true }));
      localStorage.setItem(OFFLINE_QUEUE_KEY, JSON.stringify(updated));
      return unsynced.length;
    }
    return 0;
  } catch {
    return 0;
  }
}

// ── Auto-detect and notify on status change ──────────────────

let currentStatus: ConnectionStatus = 'checking';
const listeners: Array<(status: ConnectionStatus) => void> = [];

export function startStatusMonitoring(intervalMs = 10000): void {
  const check = async () => {
    const newStatus = await checkServerStatus();
    if (newStatus !== currentStatus) {
      currentStatus = newStatus;
      listeners.forEach(fn => fn(newStatus));
      // If we just came back online, sync the offline queue
      if (newStatus === 'online') {
        void syncOfflineAuditQueue();
      }
    }
  };
  void check();
  setInterval(check, intervalMs);

  // Also listen to browser online/offline events
  window.addEventListener('online', () => void check());
  window.addEventListener('offline', () => {
    currentStatus = 'offline';
    listeners.forEach(fn => fn('offline'));
  });
}

export function onStatusChange(fn: (status: ConnectionStatus) => void): () => void {
  listeners.push(fn);
  return () => {
    const idx = listeners.indexOf(fn);
    if (idx >= 0) listeners.splice(idx, 1);
  };
}

/** Build auth headers for API calls — includes Bearer token from localStorage */
export function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = localStorage.getItem('sa_admin_token');
  if (token) headers['Authorization'] = `Bearer ${token}`;
  return headers;
}
