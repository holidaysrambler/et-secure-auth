/**
 * SecureAuth — Connection Manager
 *
 * Detects online/offline status of the auth server.
 * Provides role-aware offline prompt logic.
 * Queues offline audit entries for sync when connectivity returns.
 *
 * Sensitive stored values (admin token, offline queues) go through
 * secureStore so they are AES-GCM encrypted at rest where the platform
 * allows it, with transparent plaintext fallback elsewhere.
 */
import {
  getAdminToken, encryptForStorage, decryptFromStorage,
} from './secureStore.js';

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
  // Default: same-origin. The UI is served from https://secureauth.daddyai.online
  // with /api, /health and /ws proxied to the core, so no hardcoded IP (and no
  // mixed-content http:// URL) is needed. Standalone Electron/APK builds can
  // override with VITE_SECUREAUTH_API_URL at build time.
  const env = (import.meta as unknown as { env?: Record<string, string | undefined> }).env;
  const override = (env?.['VITE_SECUREAUTH_API_URL'] ?? '').trim().replace(/\/$/, '');
  if (override) return { baseUrl: override };
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  if (origin && !origin.startsWith('file://')) return { baseUrl: origin.replace(/\/$/, '') };
  return { baseUrl: '' }; // empty => relative same-origin URLs
}

export function setServerConfig(config: ServerConfig): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
}

/** Check if the auth server is reachable. Retries once on timeout. */
export async function checkServerStatus(baseUrl?: string): Promise<ConnectionStatus> {
  const url = baseUrl ?? getServerConfig().baseUrl;
  const attempt = async (timeoutMs: number): Promise<ConnectionStatus> => {
    try {
      const res = await fetch(`${url}/health`, {
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'Accept': 'application/json' },
        // No credentials — health check is public
        credentials: 'omit',
      });
      if (res.ok) {
        const data = await res.json() as { status?: string };
        return data.status === 'ok' ? 'online' : 'offline';
      }
      return 'offline';
    } catch {
      return 'offline';
    }
  };
  // First attempt: 5s (more forgiving on mobile / VPN)
  const first = await attempt(5000);
  if (first === 'online') return 'online';
  // Retry once after 1s — catches transient blips
  await new Promise(r => setTimeout(r, 1000));
  return attempt(5000);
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
      icon: 'Fingerprint',
      description: 'Use your device biometric to sign in offline',
      available: !!localStorage.getItem('secureauth_device_id'),
    },
    {
      id: 'usb_key',
      label: 'USB Encryption Key',
      icon: 'USB Key',
      description: 'Insert your USB drive with the encryption key file',
      available: true, // USB can be inserted at any time
    },
    {
      id: 'totp',
      label: 'Authenticator App (TOTP)',
      icon: 'TOTP',
      description: 'Enter a 6-digit code from your authenticator app',
      available: true, // TOTP works offline (time-based, no server needed)
    },
  ];

  // Admins get USB key + biometric + TOTP + backup codes
  // Regular users get TOTP + backup codes
  methods.push({
    id: 'backup_code',
    label: 'Backup Code',
    icon: 'Key',
    description: isAdmin
      ? 'Enter your emergency backup code (e.g. 856777SUPER)'
      : 'Enter one of your saved backup codes',
    available: true,
  });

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

export async function getOfflineQueue(): Promise<OfflineAuditEntry[]> {
  try {
    const raw = localStorage.getItem(OFFLINE_QUEUE_KEY);
    if (!raw) return [];
    const json = await decryptFromStorage(raw);
    if (json === null) return []; // ciphertext without its key — treat as empty
    return JSON.parse(json) as OfflineAuditEntry[];
  } catch { return []; }
}

/** Persist the queue, encrypting the whole blob at rest where supported. */
async function saveOfflineQueue(queue: OfflineAuditEntry[]): Promise<void> {
  localStorage.setItem(OFFLINE_QUEUE_KEY, await encryptForStorage(JSON.stringify(queue)));
}

export async function addOfflineAuditEntry(event: string, payload: Record<string, unknown> = {}): Promise<void> {
  const queue = await getOfflineQueue();
  queue.push({
    id: crypto.randomUUID(),
    event,
    timestamp: new Date().toISOString(),
    payload,
    synced: false,
  });
  await saveOfflineQueue(queue);
}

export async function syncOfflineAuditQueue(): Promise<number> {
  const queue = await getOfflineQueue();
  const unsynced = queue.filter(e => !e.synced);
  if (unsynced.length === 0) return 0;

  try {
    const config = getServerConfig();
    const token = getAdminToken() ?? '';
    const res = await fetch(`${config.baseUrl}/api/audit/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': stableBatchKey(unsynced.map((e) => e.id)),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({
        entries: unsynced.map((e) => ({ id: e.id, event: e.event, timestamp: e.timestamp, payload: e.payload })),
      }),
      signal: AbortSignal.timeout(5000),
    });

    if (res.ok) {
      const data = await res.json() as { duplicate?: boolean };
      if (!data.duplicate) {
        const updated = queue.map(e => ({ ...e, synced: true }));
        await saveOfflineQueue(updated);
        return unsynced.length;
      }
      // Duplicate acknowledgement — the server already has these entries.
      const updated = queue.map(e => ({ ...e, synced: true }));
      await saveOfflineQueue(updated);
      return 0;
    }
    return 0;
  } catch {
    return 0;
  }
}

// ── IndexedDB offline action queue (PWA offline-first) ────────
// Dexie-style wrapper around raw IndexedDB so offline actions can be
// queued durably and synced to the server once connectivity returns.

const OFFLINE_IDB_NAME = 'secureauth-offline-queue';
const OFFLINE_IDB_STORE = 'actions';

export interface QueuedOfflineAction {
  id: string;
  event: string;
  payload: Record<string, unknown>;
  createdAt: number;
}

function openOfflineActionDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(OFFLINE_IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(OFFLINE_IDB_STORE)) db.createObjectStore(OFFLINE_IDB_STORE, { keyPath: 'id' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function withOfflineStore<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openOfflineActionDb().then(async (db) => {
    return new Promise<T>((resolve, reject) => {
      const tx = db.transaction(OFFLINE_IDB_STORE, mode);
      const store = tx.objectStore(OFFLINE_IDB_STORE);
      const req = run(store);
      req.onsuccess = () => {
        const result = req.result;
        tx.oncomplete = () => { void db.close(); resolve(result); };
      };
      req.onerror = () => { void tx.oncomplete; db.close(); reject(req.error); };
    });
  });
}

/** Queue an offline action (e.g. sign-in/MFA attempt) in IndexedDB */
export async function enqueueOfflineAction(event: string, payload: Record<string, unknown>): Promise<void> {
  // keyPath is 'id', so the record must carry its own id — do not pass a key to put().
  // The payload is stored as an encrypted JSON string where supported (legacy
  // plaintext-object records still read fine via getPendingOfflineActions).
  const storedPayload = await encryptForStorage(JSON.stringify(payload));
  await withOfflineStore('readwrite', (store) =>
    store.put({ id: crypto.randomUUID(), event, payload: storedPayload, createdAt: Date.now() }));
}

/** Shape actually at rest: legacy records hold an object, current ones a string. */
interface RawQueuedOfflineAction {
  id: string;
  event: string;
  payload: unknown;
  createdAt: number;
}

/** Drain pending offline actions from IndexedDB (payloads decrypted to objects) */
export async function getPendingOfflineActions(): Promise<QueuedOfflineAction[]> {
  const raw = await withOfflineStore<RawQueuedOfflineAction[]>('readonly', (store) => store.getAll() as IDBRequest<RawQueuedOfflineAction[]>);
  const actions = await Promise.all(raw.map(async (a): Promise<QueuedOfflineAction> => {
    const base = { id: a.id, event: a.event, createdAt: a.createdAt };
    if (typeof a.payload !== 'string') {
      // Legacy plaintext record — use as stored.
      return { ...base, payload: (a.payload ?? {}) as Record<string, unknown> };
    }
    try {
      const json = await decryptFromStorage(a.payload);
      if (json === null) return { ...base, payload: {} }; // key lost → keep id/timestamp, empty payload
      return { ...base, payload: JSON.parse(json) as Record<string, unknown> };
    } catch {
      return { ...base, payload: {} };
    }
  }));
  return actions.sort((a, b) => a.createdAt - b.createdAt);
}

/** Remove a synced/cleared offline action */
export async function deleteOfflineAction(id: string): Promise<void> {
  const db = await openOfflineActionDb();
  return new Promise<void>((resolve, reject) => {
    const tx = db.transaction(OFFLINE_IDB_STORE, 'readwrite');
    tx.objectStore(OFFLINE_IDB_STORE).delete(id);
    tx.oncomplete = () => { void db.close(); resolve(); };
    tx.onerror = () => { void db.close(); reject(tx.error); };
  });
}

/** Stable FNV-1a hash used as a per-batch Idempotency-Key (retry-safe). */
function stableBatchKey(ids: string[]): string {
  let hash = 0x811c9dc5;
  const input = ids.slice().sort().join(',');
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return `sb-${(hash >>> 0).toString(16)}-${ids.length}`;
}

/** Sync all pending IndexedDB offline actions to the server */
export async function syncOfflineQueueViaIdb(baseUrl: string, token?: string): Promise<number> {
  const actions = await getPendingOfflineActions();
  if (actions.length === 0) return 0;
  const res = await fetch(`${baseUrl}/api/audit/sync`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      // Request-level idempotency: same pending batch ⇒ same key ⇒ server
      // acknowledges a retry without re-appending to the ledger.
      'Idempotency-Key': stableBatchKey(actions.map((a) => a.id)),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({
      entries: actions.map((a) => ({
        id: a.id,
        event: a.event,
        timestamp: new Date(a.createdAt).toISOString(),
        payload: a.payload,
      })),
    }),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) return 0;
  const data = await res.json() as { synced?: number; duplicate?: boolean };
  for (const a of actions) { await deleteOfflineAction(a.id); }
  return data.duplicate ? 0 : (data.synced ?? actions.length);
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
      // If we just came back online, sync the offline queues (localStorage + IndexedDB)
      if (newStatus === 'online') {
        void syncOfflineAuditQueue();
        const cfg = getServerConfig();
        const tkn = getAdminToken() ?? undefined;
        void syncOfflineQueueViaIdb(cfg.baseUrl, tkn).catch(() => {});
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

/** Build auth headers for API calls — includes Bearer token (in-memory cache post-hydration) */
export function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = getAdminToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  return headers;
}
