/**
 * SecureAuth — Electron Main Process
 *
 * What this does:
 *  1. Spawns the Node.js core API server as a child process
 *  2. Opens a BrowserWindow pointing at the sign-in UI (served by core)
 *  3. Opens a second BrowserWindow for the Admin Console on port 3002
 *  4. Bundles PostgreSQL connection setup instructions on first launch
 *  5. Provides system tray icon with quick-access menu
 *  6. Cleans up child processes on quit
 */
import {
  app, BrowserWindow, Menu, Tray, shell,
  dialog, ipcMain, nativeImage,
} from 'electron';
import { spawn, type ChildProcess } from 'child_process';
import * as path from 'path';
import * as fs from 'fs';

const isDev  = process.env['NODE_ENV'] === 'development';
const ROOT   = isDev
  ? path.join(__dirname, '..', '..')
  : path.join(process.resourcesPath, 'app');

let mainWindow:    BrowserWindow | null = null;
let consoleWindow: BrowserWindow | null = null;
let tray:          Tray | null = null;
let coreProcess:   ChildProcess | null = null;

// ── Launch the core API server ────────────────────────────────
function startCoreServer(): Promise<void> {
  return new Promise((resolve, reject) => {
    const nodeExe = process.execPath;

    const coreEntry = isDev
      ? path.join(ROOT, 'packages', 'core', 'src', 'index.ts')
      : path.join(ROOT, 'packages', 'core', 'dist', 'index.js');

    const env = {
      ...process.env,
      NODE_ENV: isDev ? 'development' : 'production',
      PORT: '3000',
      // Load .env from userData in production
      DATABASE_URL:              process.env['DATABASE_URL'] ?? loadEnvValue('DATABASE_URL'),
      OIDC_ISSUER:               process.env['OIDC_ISSUER'] ?? 'http://localhost:3000',
      OIDC_JWKS_PRIVATE_KEY:     process.env['OIDC_JWKS_PRIVATE_KEY'] ?? loadEnvValue('OIDC_JWKS_PRIVATE_KEY'),
      SECURE_AUTH_ENCRYPTION_KEY: process.env['SECURE_AUTH_ENCRYPTION_KEY'] ?? loadEnvValue('SECURE_AUTH_ENCRYPTION_KEY'),
      COOKIE_SECRET:             process.env['COOKIE_SECRET'] ?? loadEnvValue('COOKIE_SECRET'),
      WEBAUTHN_RP_ID:            'localhost',
      WEBAUTHN_RP_ORIGIN:        'http://localhost:3000',
      CORS_ALLOWED_ORIGINS:      'http://localhost:3001,http://localhost:3002',
      SECUREAUTH_APP_ROOT:       ROOT,
      ...(isDev ? {} : { ELECTRON_RUN_AS_NODE: '1' }),
    };

    const args = isDev ? ['tsx', coreEntry] : [coreEntry];
    coreProcess = spawn(nodeExe, args, { env, cwd: ROOT, shell: isDev });

    let started = false;

    coreProcess.stdout?.on('data', (data: Buffer) => {
      const msg = data.toString();
      console.log('[core]', msg.trim());
      if (!started && msg.includes('3000')) {
        started = true;
        setTimeout(resolve, 500);  // extra buffer for DB connections
      }
    });

    coreProcess.stderr?.on('data', (data: Buffer) => {
      console.error('[core:err]', data.toString().trim());
    });

    coreProcess.on('error', reject);
    coreProcess.on('exit', (code) => {
      console.log(`[core] exited with code ${code}`);
    });

    // Fallback: resolve after 5s regardless
    setTimeout(() => { if (!started) resolve(); }, 5000);
  });
}

// ── Load a value from the user-data .env file ─────────────────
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

// ── Create the sign-in window ─────────────────────────────────
function createMainWindow(): void {
  mainWindow = new BrowserWindow({
    width:  480,
    height: 700,
    minWidth:  420,
    minHeight: 600,
    title: 'SecureAuth',
    backgroundColor: '#f5f5f7',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js'),
    },
    show: false,
  });

  mainWindow.loadURL('http://localhost:3000/sign-in');

  mainWindow.once('ready-to-show', () => {
    mainWindow?.show();
  });

  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.setMenu(null);
}

// ── Create the admin console window ──────────────────────────
function createConsoleWindow(): void {
  consoleWindow = new BrowserWindow({
    width:  1280,
    height: 800,
    minWidth:  900,
    minHeight: 600,
    title: 'SecureAuth — Admin Console',
    backgroundColor: '#1c1c1e',
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js'),
    },
    show: false,
  });

  consoleWindow.loadURL('http://localhost:3000/console/');

  consoleWindow.once('ready-to-show', () => {
    consoleWindow?.show();
  });

  consoleWindow.on('closed', () => { consoleWindow = null; });
}

// ── Tray icon ─────────────────────────────────────────────────
function createTray(): void {
  const iconPath = path.join(__dirname, '..', 'assets', 'tray-icon.png');
  const icon = fs.existsSync(iconPath)
    ? nativeImage.createFromPath(iconPath)
    : nativeImage.createEmpty();

  tray = new Tray(icon);
  tray.setToolTip('SecureAuth');

  const contextMenu = Menu.buildFromTemplate([
    { label: 'Open Sign-In',      click: () => { if (!mainWindow)    createMainWindow();    else mainWindow.focus(); } },
    { label: 'Open Admin Console',click: () => { if (!consoleWindow) createConsoleWindow(); else consoleWindow.focus(); } },
    { type: 'separator' },
    { label: 'Open Docs',         click: () => shell.openExternal('https://github.com/logto-io/logto/tree/master/docs') },
    { type: 'separator' },
    { label: 'Quit SecureAuth',   click: () => app.quit() },
  ]);

  tray.setContextMenu(contextMenu);
  tray.on('click', () => {
    if (!mainWindow) createMainWindow(); else mainWindow.focus();
  });
}

// ── First-run setup check ─────────────────────────────────────
async function checkFirstRun(): Promise<void> {
  const envPath = path.join(app.getPath('userData'), '.env');
  if (!fs.existsSync(envPath)) {
    const result = await dialog.showMessageBox({
      type: 'info',
      title: 'SecureAuth — First Run Setup',
      message: 'Welcome to SecureAuth!',
      detail:
        'Before starting, you need to:\n\n' +
        '1. Set up a PostgreSQL database\n' +
        '2. Create a .env file at:\n   ' + envPath + '\n\n' +
        'Copy the .env.example from the installation folder as a template.\n\n' +
        'The app will open the .env.example location for you.',
      buttons: ['Open .env.example', 'Skip for now'],
    });

    if (result.response === 0) {
      const examplePath = isDev
        ? path.join(ROOT, '.env.example')
        : path.join(process.resourcesPath, '.env.example');
      if (fs.existsSync(examplePath)) shell.openPath(path.dirname(examplePath));
    }
  }
}

// ── App lifecycle ─────────────────────────────────────────────
app.on('ready', async () => {
  await checkFirstRun();

  createTray();

  // Show loading splash
  const splash = new BrowserWindow({
    width: 400, height: 260,
    frame: false, transparent: true,
    alwaysOnTop: true, skipTaskbar: true,
    webPreferences: { nodeIntegration: false },
  });
  splash.loadURL(`data:text/html,
    <html><body style="margin:0;background:#1c1c1e;display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;font-family:-apple-system,sans-serif;color:#fff;border-radius:16px">
      <div style="font-size:40px;margin-bottom:12px">🔐</div>
      <div style="font-size:22px;font-weight:700">SecureAuth</div>
      <div style="font-size:13px;color:#8e8e93;margin-top:8px">Starting services…</div>
    </body></html>
  `);

  try {
    await startCoreServer();
  } catch (err) {
    console.error('Core server failed to start:', err);
  }

  splash.close();
  createMainWindow();
});

app.on('window-all-closed', () => {
  // Keep running in tray on Windows/Linux
  if (process.platform === 'darwin') app.quit();
});

app.on('activate', () => {
  if (!mainWindow) createMainWindow();
});

app.on('before-quit', () => {
  if (coreProcess) {
    coreProcess.kill('SIGTERM');
    coreProcess = null;
  }
});

// ── IPC handlers ──────────────────────────────────────────────
ipcMain.handle('open-console', () => {
  if (!consoleWindow) createConsoleWindow();
  else consoleWindow.focus();
});

ipcMain.handle('get-version', () => app.getVersion());
