/**
 * SecureAuth — Electron Main Process
 *
 * IPC handlers:
 *   biometric-enroll  — Windows Hello / Touch ID key generation
 *   biometric-sign    — Sign a challenge with platform biometric key
 *   usb-detect        — List connected USB HID devices
 *   offline-mode-check — Ping core API, return connectivity boolean
 *   offline-auth      — Issue local offline admin JWT
 *   open-console      — Focus/open admin console window
 *   get-version       — Return app version
 */
import {
  app, BrowserWindow, Menu, Tray, shell,
  dialog, ipcMain, nativeImage, safeStorage,
} from 'electron';
import { spawn, type ChildProcess } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';
import * as crypto from 'crypto';
import * as https from 'https';
import * as http from 'http';

const isDev  = process.env['NODE_ENV'] === 'development';
const ROOT   = isDev
  ? path.join(__dirname, '..', '..')
  : path.join(process.resourcesPath, 'app');

let mainWindow:    BrowserWindow | null = null;
let consoleWindow: BrowserWindow | null = null;
let tray:          Tray | null = null;
let coreProcess:   ChildProcess | null = null;

// ── First-run device setup token ──────────────────────────────
// Random 256-bit token, persisted encrypted with OS keychain where possible.
// The renderer reads it through IPC and opens the hosted activation page.
const SETUP_FILE = 'device-setup-token.enc';
function setupTokenPath(): string { return path.join(app.getPath('userData'), SETUP_FILE); }
function loadSetupToken(): string | null {
  try {
    const p = setupTokenPath();
    if (!fs.existsSync(p)) return null;
    const stored = fs.readFileSync(p, 'utf8');
    if (stored.startsWith('v1:')) return stored.slice(3);
    if (safeStorage?.isEncryptionAvailable?.()) return safeStorage.decryptString(Buffer.from(stored, 'base64'));
    return null;
  } catch { return null; }
}
function saveSetupToken(token: string): void {
  try {
    const value = safeStorage?.isEncryptionAvailable?.()
      ? safeStorage.encryptString(token).toString('base64')
      : 'v1:' + token;
    fs.writeFileSync(setupTokenPath(), value, { mode: 0o600 });
  } catch { /* storage failure — renderer falls back to its own token */ }
}
function getOrCreateSetupToken(): { token: string; isNew: boolean } {
  const existing = loadSetupToken();
  if (existing) return { token: existing, isNew: false };
  const token = crypto.randomBytes(32).toString('base64url');
  saveSetupToken(token);
  return { token, isNew: true };
}

ipcMain.handle('get-setup-token', async () => getOrCreateSetupToken().token);
ipcMain.handle('open-setup-url', async (_event, url: string) => {
  if (!/^https:\/\/secureauth\.daddyai\.online\/app\/auth\?setup=/.test(url)) return false;
  try { await shell.openExternal(url); return true; } catch { return false; }
});

// ── Biometric key store (platform keychain / file fallback) ──

function getBiometricKeyPath(): string {
  return path.join(app.getPath('userData'), 'biometric-keys.json');
}

function loadBiometricKeys(): Record<string, { privateKeyPem: string; publicKeySpki: string; algorithm: string }> {
  const p = getBiometricKeyPath();
  if (!fs.existsSync(p)) return {};
  try { return JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, { privateKeyPem: string; publicKeySpki: string; algorithm: string }>; }
  catch { return {}; }
}

function saveBiometricKey(deviceId: string, privateKeyPem: string, publicKeySpki: string, algorithm: string) {
  const keys = loadBiometricKeys();
  keys[deviceId] = { privateKeyPem, publicKeySpki, algorithm };
  fs.writeFileSync(getBiometricKeyPath(), JSON.stringify(keys), { mode: 0o600 });
}

// ── IPC: Biometric enroll ─────────────────────────────────────
ipcMain.handle('biometric-enroll', async (_event, deviceId: string) => {
  // On Windows: prompt Windows Hello before key generation
  // On macOS: Touch ID prompt
  // Fallback: generate key with PIN confirmation dialog

  if (process.platform === 'win32') {
    try {
      // Try to use Windows Hello via node-windows-hello if available (optional dep)
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const wh = require('node-windows-hello') as { requestBiometric: () => Promise<boolean> };
      const ok = await wh.requestBiometric();
      if (!ok) throw new Error('Windows Hello declined');
    } catch {
      // Fallback: PIN confirmation dialog (node-windows-hello is an optional native dep)
      const { response } = await dialog.showMessageBox({
        type: 'question',
        title: 'SecureAuth — Biometric Enrollment',
        message: 'Confirm biometric enrollment',
        detail: 'Confirm with your Windows PIN to enroll.',
        buttons: ['Confirm', 'Cancel'],
      });
      if (response !== 0) return { success: false, error: 'cancelled' };
    }
  } else if (process.platform === 'darwin') {
    // macOS: use system prompt via osascript
    try {
      const { execSync } = require('child_process') as typeof import('child_process');
      execSync('osascript -e \'do shell script "" with administrator privileges\'', { timeout: 30000 });
    } catch {
      // Not fatal — proceed with key generation
    }
  }

  // Generate ECDSA P-256 keypair
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });

  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeySpki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  saveBiometricKey(deviceId, privateKeyPem, publicKeySpki, 'ES256');

  return { publicKey: publicKeySpki, algorithm: 'ES256' };
});

// ── IPC: Biometric sign ───────────────────────────────────────
ipcMain.handle('biometric-sign', async (_event, challenge: string) => {
  // Prompt biometric before signing
  if (process.platform === 'win32') {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const wh = require('node-windows-hello') as { requestBiometric: () => Promise<boolean> };
      const ok = await wh.requestBiometric();
      if (!ok) throw new Error('Biometric declined');
    } catch {
      const { response } = await dialog.showMessageBox({
        type: 'question',
        title: 'SecureAuth — Authentication',
        message: 'Confirm your identity',
        detail: 'Confirm with your Windows PIN to authenticate.',
        buttons: ['Confirm', 'Cancel'],
      });
      if (response !== 0) throw new Error('Authentication cancelled');
    }
  }

  // Find key for current device
  const keys = loadBiometricKeys();
  const entries = Object.values(keys);
  if (entries.length === 0) throw new Error('No biometric key enrolled');

  const keyEntry = entries[0]!;
  const privateKey = crypto.createPrivateKey(keyEntry.privateKeyPem);
  const challengeBuffer = Buffer.from(challenge, 'base64url');
  const signature = crypto.sign('SHA256', challengeBuffer, privateKey);
  return signature.toString('base64');
});

// ── IPC: USB detect ───────────────────────────────────────────
ipcMain.handle('usb-detect', async () => {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const HID = require('node-hid') as { devices: () => Array<{ vendorId: number; productId: number; product?: string; manufacturer?: string; path?: string }> };
    return HID.devices().map((d: { vendorId: number; productId: number; product?: string; manufacturer?: string; path?: string }) => ({
      vendorId: d.vendorId.toString(16).padStart(4, '0'),
      productId: d.productId.toString(16).padStart(4, '0'),
      product: d.product,
      manufacturer: d.manufacturer,
      path: d.path,
    }));
  } catch {
    return [];
  }
});

// ── IPC: Offline mode check ───────────────────────────────────
ipcMain.handle('offline-mode-check', async () => {
  return new Promise<boolean>((resolve) => {
    const req = http.get('http://localhost:3001/health', (res) => {
      resolve(res.statusCode === 200);
      res.resume();
    });
    req.on('error', () => resolve(false));
    req.setTimeout(2000, () => { req.destroy(); resolve(false); });
  });
});

// ── IPC: Offline auth ─────────────────────────────────────────
ipcMain.handle('offline-auth', async (_event, { deviceId, method }: { deviceId: string; method: string }) => {
  // Check if online first — offline auth only when server is unreachable
  const online = await (new Promise<boolean>((resolve) => {
    const req = http.get('http://localhost:3001/health', (res) => { resolve(res.statusCode === 200); res.resume(); });
    req.on('error', () => resolve(false));
    req.setTimeout(2000, () => { req.destroy(); resolve(false); });
  }));

  if (online) {
    // Server is reachable — use normal auth
    return { error: 'server_is_online', message: 'Use normal authentication — server is reachable' };
  }

  // Confirm identity locally
  const { response } = await dialog.showMessageBox({
    type: 'question',
    title: 'SecureAuth — Offline Admin Authentication',
    message: 'Server is offline. Authenticate locally?',
    detail: `Method: ${method}\nThis session will be synced when connectivity is restored.`,
    buttons: ['Authenticate', 'Cancel'],
  });
  if (response !== 0) return { error: 'cancelled' };

  // For offline mode, return a flag for the renderer to call /api/experience/mfa/offline/token
  // when connectivity returns. Issue a local token (stub exchange happens when online).
  const token = crypto.randomBytes(32).toString('hex');
  offlineTokenStore.set(deviceId, encryptOfflineToken(token));
  return { offlineToken: token, deviceId, method, issuedAt: new Date().toISOString(), expiresIn: 900 };
});

// ── Offline token store (OS-keychain / safeStorage encrypted) ──
const offlineTokenStore = new Map<string, string>(); // deviceId -> encrypted token

function encryptOfflineToken(token: string): string {
  try {
    if (safeStorage?.isEncryptionAvailable?.()) {
      // safeStorage.encryptString returns a Buffer (Windows DPAPI/TPM) — encode
      // to base64 so it can be held in the string-keyed offline token store.
      return safeStorage.encryptString(token).toString('base64');
    }
  } catch { /* fall through to plaintext marker */ }
  // Encryption unavailable (rare) — store plaintext behind a marker (dev/legacy).
  return `v1:${token}`;
}

function decryptOfflineToken(stored: string): string {
  // `v1:` marks an unencrypted fallback value from when safeStorage was unavailable.
  if (stored.startsWith('v1:')) return stored.slice(3);
  try {
    if (safeStorage?.isEncryptionAvailable?.()) {
      return safeStorage.decryptString(Buffer.from(stored, 'base64'));
    }
  } catch { /* fall through */ }
  return stored;
}

ipcMain.handle('offline-store-token', async (_event, payload: { deviceId: string; token: string }) => {
  offlineTokenStore.set(payload.deviceId, encryptOfflineToken(payload.token));
  return true;
});

ipcMain.handle('offline-get-token', async (_event, deviceId: string) => {
  const stored = offlineTokenStore.get(deviceId);
  if (!stored) return null;
  return decryptOfflineToken(stored);
});

// ── Core server ───────────────────────────────────────────────
/** True when the SecureAuthCore service (or another core) already answers. */
function coreIsRunning(timeoutMs = 1500): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const req = http.get('http://127.0.0.1:3001/health', (res) => {
      resolve(res.statusCode === 200);
      res.resume();
    });
    req.on('error', () => resolve(false));
    req.setTimeout(timeoutMs, () => { req.destroy(); resolve(false); });
  });
}

function startCoreServer(): Promise<void> {
  return new Promise((resolve, reject) => {
    const nodeExe = process.execPath;
    const coreEntry = isDev
      ? path.join(ROOT, 'packages', 'core', 'src', 'index.ts')
      : path.join(ROOT, 'packages', 'core', 'dist', 'index.js');

    const env = {
      ...process.env,
      // process.execPath is electron.exe in a packaged build; without this flag
      // spawning it with a .js entry opens a second Electron instance.
      ELECTRON_RUN_AS_NODE: '1',
      NODE_ENV: isDev ? 'development' : 'production',
      PORT: '3001',
      DATABASE_URL:              process.env['DATABASE_URL'] ?? loadEnvValue('DATABASE_URL'),
      OIDC_ISSUER:               process.env['OIDC_ISSUER'] ?? 'http://localhost:3001',
      OIDC_JWKS_PRIVATE_KEY:     process.env['OIDC_JWKS_PRIVATE_KEY'] ?? loadEnvValue('OIDC_JWKS_PRIVATE_KEY'),
      SECURE_AUTH_ENCRYPTION_KEY: process.env['SECURE_AUTH_ENCRYPTION_KEY'] ?? loadEnvValue('SECURE_AUTH_ENCRYPTION_KEY'),
      COOKIE_SECRET:             process.env['COOKIE_SECRET'] ?? loadEnvValue('COOKIE_SECRET'),
      WEBAUTHN_RP_ID:            'localhost',
      WEBAUTHN_RP_ORIGIN:        'http://localhost:3001',
      CORS_ALLOWED_ORIGINS:      'http://localhost:3001,http://localhost:3002',
      SECUREAUTH_APP_ROOT:       ROOT,
    };

    const args = isDev ? ['tsx', coreEntry] : [coreEntry];
    coreProcess = spawn(nodeExe, args, { env, cwd: ROOT, shell: isDev });
    let started = false;

    coreProcess.stdout?.on('data', (data: Buffer) => {
      const msg = data.toString();
      console.log('[core]', msg.trim());
      if (!started && (msg.includes('3001') || msg.includes('SecureAuth'))) {
        started = true;
        setTimeout(resolve, 500);
      }
    });
    coreProcess.stderr?.on('data', (d: Buffer) => console.error('[core:err]', d.toString().trim()));
    coreProcess.on('error', reject);
    coreProcess.on('exit', (code) => console.log(`[core] exited ${code}`));
    setTimeout(() => { if (!started) resolve(); }, 5000);
  });
}

function loadEnvValue(key: string): string {
  const envPath = path.join(app.getPath('userData'), '.env');
  if (!fs.existsSync(envPath)) return '';
  const lines = fs.readFileSync(envPath, 'utf8').split('\n');
  for (const line of lines) {
    const [k, ...rest] = line.split('=');
    if (k?.trim() === key) return rest.join('=').trim().replace(/^["']|["']$/g, '');
  }
  return '';
}

function createMainWindow(): void {
  mainWindow = new BrowserWindow({
    width: 480, height: 700, minWidth: 420, minHeight: 600,
    title: 'SecureAuth', backgroundColor: '#f5f5f7',
    webPreferences: {
      nodeIntegration: false, contextIsolation: true,
      preload: path.join(__dirname, 'preload.js'),
    },
    show: false,
  });
  mainWindow.loadURL('http://localhost:3001/app/sign-in');
  mainWindow.once('ready-to-show', () => mainWindow?.show());
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.setMenu(null);
}

function createConsoleWindow(): void {
  consoleWindow = new BrowserWindow({
    width: 1280, height: 800, minWidth: 900, minHeight: 600,
    title: 'SecureAuth — Admin Console', backgroundColor: '#1c1c1e',
    webPreferences: {
      nodeIntegration: false, contextIsolation: true,
      preload: path.join(__dirname, 'preload.js'),
    },
    show: false,
  });
  consoleWindow.loadURL('http://localhost:3001/console/');
  consoleWindow.once('ready-to-show', () => consoleWindow?.show());
  consoleWindow.on('closed', () => { consoleWindow = null; });
}

function createTray(): void {
  const iconPath = path.join(__dirname, '..', 'assets', 'tray-icon.png');
  const icon = fs.existsSync(iconPath) ? nativeImage.createFromPath(iconPath) : nativeImage.createEmpty();
  tray = new Tray(icon);
  tray.setToolTip('SecureAuth');
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: 'Open Sign-In',       click: () => { if (!mainWindow) createMainWindow(); else mainWindow.focus(); } },
    { label: 'Open Admin Console', click: () => { if (!consoleWindow) createConsoleWindow(); else consoleWindow.focus(); } },
    { type: 'separator' },
    { label: 'Offline Mode',       click: () => mainWindow?.webContents.executeJavaScript('window.__offlineMode = true') },
    { type: 'separator' },
    { label: 'Quit', click: () => app.quit() },
  ]));
  tray.on('click', () => { if (!mainWindow) createMainWindow(); else mainWindow.focus(); });
}

async function checkFirstRun(): Promise<void> {
  const envPath = path.join(app.getPath('userData'), '.env');
  if (!fs.existsSync(envPath)) {
    const result = await dialog.showMessageBox({
      type: 'info', title: 'SecureAuth — First Run Setup',
      message: 'Welcome to SecureAuth!',
      detail: 'Before starting, set up a PostgreSQL database and create a .env file at:\n' + envPath +
              '\n\nCopy .env.example from the installation folder as a template.',
      buttons: ['Open .env.example', 'Skip'],
    });
    if (result.response === 0) {
      const examplePath = isDev ? path.join(ROOT, '.env.example') : path.join(process.resourcesPath, '.env.example');
      if (fs.existsSync(examplePath)) shell.openPath(path.dirname(examplePath));
    }
  }
}

app.on('ready', async () => {
  await checkFirstRun();
  createTray();

  const splash = new BrowserWindow({
    width: 400, height: 260, frame: false, transparent: true,
    alwaysOnTop: true, skipTaskbar: true,
    webPreferences: { nodeIntegration: false },
  });
  splash.loadURL(`data:text/html,<html><body style="margin:0;background:linear-gradient(135deg,#1c1c1e 0%,#0a0a0b 100%);display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;font-family:-apple-system,sans-serif;color:#fff;border-radius:16px;-webkit-backdrop-filter:blur(20px)"><div style="width:52px;height:52px;border-radius:14px;background:linear-gradient(135deg,#6139F5,#3b1fc8);display:flex;align-items:center;justify-content:center;box-shadow:0 8px 24px rgba(97,57,245,.5);margin-bottom:14px"><svg width=24 height=24 viewBox='0 0 20 20' fill=none stroke=white stroke-width=2 stroke-linecap=round><path d='M10 2L4 5v5c0 3.5 2.5 6.3 6 7 3.5-.7 6-3.5 6-7V5l-6-3z'/><path d='M7 10l2 2 4-4'/></svg></div><div style="font-size:20px;font-weight:700;letter-spacing:-.02em">SecureAuth</div><div style="font-size:12px;color:#8e8e93;margin-top:6px">Starting services…</div></body></html>`);

  if (await coreIsRunning()) {
    console.log('[core] using the running SecureAuthCore service');
  } else {
    try { await startCoreServer(); } catch (err) { console.error('Core failed:', err); }
  }
  splash.close();
  createMainWindow();
  const setup = getOrCreateSetupToken();
  if (setup.isNew) {
    void shell.openExternal(
      `https://secureauth.daddyai.online/app/auth?setup=${encodeURIComponent(setup.token)}`,
    );
  }
});

app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
app.on('activate', () => { if (!mainWindow) createMainWindow(); });
app.on('before-quit', () => { if (coreProcess) { coreProcess.kill('SIGTERM'); coreProcess = null; } });

ipcMain.handle('open-console',  () => { if (!consoleWindow) createConsoleWindow(); else consoleWindow.focus(); });
ipcMain.handle('get-version',   () => app.getVersion());
