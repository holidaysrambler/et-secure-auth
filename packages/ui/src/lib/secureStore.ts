/**
 * SecureAuth — encrypted-at-rest browser storage
 *
 * Wraps sensitive localStorage values (the admin session token) in Web Crypto
 * AES-256-GCM so they are not readable straight off disk in backups or
 * forensic copies of browser storage.
 *
 * Fallback (supported-use-case gating): `crypto.subtle` only exists in a
 * secure context (https:// or localhost — Electron file:// counts too). When
 * the app is served over plain http:// (e.g. a LAN-IP deployment), browsers
 * withhold the API, so values are stored exactly as before (plaintext) and
 * read transparently. Nothing breaks either way.
 *
 * Key handling: a non-extractable AES-GCM CryptoKey is generated once and kept
 * in IndexedDB — the raw key material can never be exported by any script;
 * same-origin code can only ask the browser to use it. Creation is atomic
 * (IDB `add`), so two tabs opening at once converge on one key.
 *
 * Value format: `enc:v1:<iv-b64>.<ciphertext-b64>` — the prefix distinguishes
 * encrypted values from legacy plaintext, so pre-existing data reads without a
 * migration step and is re-encrypted on the next write (and eagerly on
 * `hydrateSecureStorage()`).
 *
 * NOTE: this file is mirrored byte-for-byte in packages/ui/src/lib and
 * packages/console/src/lib — the two apps are standalone bundles that share
 * `sa_admin_token` on the same origin, so both must produce/consume identical
 * ciphertext. Keep the copies in sync.
 */

const ADMIN_TOKEN_KEY = 'sa_admin_token';
const ENC_PREFIX = 'enc:v1:';
const KEYSTORE_DB = 'secureauth-keystore';
const KEYSTORE_STORE = 'keys';
const KEY_ID = 'storage-key';

/** Cached non-extractable AES-GCM key (null until proven usable). */
let keyCache: CryptoKey | null = null;
let keyPromise: Promise<CryptoKey | null> | null = null;

/** Decrypted admin token, in memory only — keeps authHeaders() synchronous. */
let cachedAdminToken: string | null = null;
let hydrated = false;

/** Encryption is only possible where Web Crypto + IndexedDB both exist. */
function encryptionSupported(): boolean {
  try {
    return (
      typeof crypto !== 'undefined' &&
      typeof crypto.subtle !== 'undefined' &&
      typeof indexedDB !== 'undefined'
    );
  } catch {
    return false;
  }
}

// ── IndexedDB keystore ────────────────────────────────────────

function openKeystore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(KEYSTORE_DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(KEYSTORE_STORE)) {
        db.createObjectStore(KEYSTORE_STORE, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new Error('keystore blocked'));
  });
}

function idbGet(db: IDBDatabase, key: string): Promise<{ key: CryptoKey } | undefined> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEYSTORE_STORE, 'readonly');
    const req = tx.objectStore(KEYSTORE_STORE).get(key);
    req.onsuccess = () => resolve(req.result as { key: CryptoKey } | undefined);
    req.onerror = () => reject(req.error);
  });
}

/** Atomic create — rejects with a constraint error if the record exists. */
function idbAdd(db: IDBDatabase, value: { id: string; key: CryptoKey }): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEYSTORE_STORE, 'readwrite');
    tx.objectStore(KEYSTORE_STORE).add(value);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

async function loadOrCreateKey(): Promise<CryptoKey | null> {
  try {
    const db = await openKeystore();
    try {
      const existing = await idbGet(db, KEY_ID);
      if (existing?.key) return existing.key;

      const key = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false, // non-extractable — key material can never be exported
        ['encrypt', 'decrypt'],
      );
      try {
        await idbAdd(db, { id: KEY_ID, key });
      } catch {
        // Another tab created the key first — the IDB `add` conflict means
        // we must converge on the winner (below), not on our own key.
      }
      // Re-read so both racers end up with the same stored key.
      const winner = await idbGet(db, KEY_ID);
      return winner?.key ?? null;
    } finally {
      db.close();
    }
  } catch {
    return null; // no IDB / quota / blocked → caller falls back to plaintext
  }
}

function getKey(): Promise<CryptoKey | null> {
  if (keyCache) return Promise.resolve(keyCache);
  if (!encryptionSupported()) return Promise.resolve(null);
  if (!keyPromise) {
    keyPromise = loadOrCreateKey().then((key) => {
      if (key) keyCache = key;
      else keyPromise = null; // transient failure → retry on a later call
      return key;
    });
  }
  return keyPromise;
}

// ── Base64 helpers (btoa/atob are binary-string based) ────────

function toB64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function fromB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ── Public encrypt / decrypt (with plaintext fallback) ────────

/**
 * Encrypt a value for storage. Returns `enc:v1:…` ciphertext, or the input
 * unchanged when the context can't encrypt (plain-http deployment).
 */
export async function encryptForStorage(value: string): Promise<string> {
  const key = await getKey();
  if (!key) return value;
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      new TextEncoder().encode(value),
    );
    return `${ENC_PREFIX}${toB64(iv)}.${toB64(new Uint8Array(ciphertext))}`;
  } catch {
    return value;
  }
}

/**
 * Decrypt a stored value. Legacy plaintext passes through unchanged; an
 * `enc:v1:` value that cannot be decrypted (key lost) yields null instead of
 * leaking ciphertext into a bearer header.
 */
export async function decryptFromStorage(value: string): Promise<string | null> {
  if (!value.startsWith(ENC_PREFIX)) return value;
  const key = await getKey();
  if (!key) return null;
  try {
    const body = value.slice(ENC_PREFIX.length);
    const dot = body.indexOf('.');
    if (dot <= 0) return null;
    const iv = fromB64(body.slice(0, dot));
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      fromB64(body.slice(dot + 1)),
    );
    return new TextDecoder().decode(plaintext);
  } catch {
    return null;
  }
}

// ── Admin session token ───────────────────────────────────────

/**
 * Decrypt the stored admin token into memory and upgrade any legacy
 * plaintext value to ciphertext. Must complete before the first render so
 * synchronous readers (`authHeaders()`) see the token. Never rejects.
 */
export async function hydrateSecureStorage(): Promise<void> {
  try {
    await getKey();
    const raw = localStorage.getItem(ADMIN_TOKEN_KEY);
    if (raw !== null) {
      const token = await decryptFromStorage(raw);
      cachedAdminToken = token;
      if (token !== null && !raw.startsWith(ENC_PREFIX)) {
        // Legacy plaintext at rest → re-encrypt (no-op when unsupported).
        localStorage.setItem(ADMIN_TOKEN_KEY, await encryptForStorage(token));
      }
    }
  } catch {
    // Leave the cache empty; getAdminToken() falls back to a raw sync read.
  }
  hydrated = true;
}

/** Synchronous token read — backed by the in-memory cache after hydration. */
export function getAdminToken(): string | null {
  if (hydrated) return cachedAdminToken;
  // Pre-hydration safety net: plaintext values still read, encrypted ones
  // stay hidden rather than being handed out as a bearer token.
  try {
    const raw = localStorage.getItem(ADMIN_TOKEN_KEY);
    if (raw === null || raw.startsWith(ENC_PREFIX)) return null;
    return raw;
  } catch {
    return null;
  }
}

/** Store the admin token (encrypted at rest where supported). */
export async function setAdminToken(token: string): Promise<void> {
  localStorage.setItem(ADMIN_TOKEN_KEY, await encryptForStorage(token));
  cachedAdminToken = token;
  hydrated = true;
}

/** Forget the admin token (sign-out / session expiry). */
export function clearAdminToken(): void {
  try {
    localStorage.removeItem(ADMIN_TOKEN_KEY);
  } catch {
    /* storage unavailable — cache clear below is what matters */
  }
  cachedAdminToken = null;
  hydrated = true;
}
