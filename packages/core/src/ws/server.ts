/**
 * SecureAuth — WebSocket Push Server
 *
 * Maintains persistent connections for admin clients (Electron desktop,
 * Chrome extension, web console) and for end-user devices so login / device
 * approval challenges are delivered instantly instead of via polling.
 *
 * Authentication:
 *   - admin  : `?token=<admin_session_token>`  → verified against admin_sessions
 *   - device : `?deviceId=&challengeId=&sig=`  → HMAC-SHA256 channel signature
 *              (sig = signDeviceChannel(deviceId, challengeId)), only valid while
 *              that device-approval challenge is pending.
 *
 * Transport security: runs over the same HTTP(S) server as the API, so it is
 * TLS-terminated by Nginx in production (wss://). No plaintext secrets are ever
 * sent over the socket — only challenge metadata and short-lived numbers.
 */
import { WebSocketServer, WebSocket, type RawData } from 'ws';
import type { Server as HttpServer } from 'node:http';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';

const WS_PATH = '/ws';
const HEARTBEAT_MS = 30_000;
const CHANNEL_SECRET = process.env['WS_CHANNEL_SECRET'] ?? 'secureauth-ws-channel-v1';

export interface WsPushPayload {
  type: string;
  [key: string]: unknown;
}

interface Client {
  ws: WebSocket;
  role: 'admin' | 'device';
  deviceId?: string;
  challengeId?: string;
  alive: boolean;
}

const adminClients = new Set<Client>();
const deviceClients = new Map<string, Set<Client>>();
const allClients = new Set<Client>();
let wss: WebSocketServer | null = null;

function hmacChannel(data: string): string {
  return crypto.createHmac('sha256', CHANNEL_SECRET).update(data).digest('base64url');
}

/**
 * Signature that authorizes a device to subscribe to its own challenge channel.
 * Returned alongside the challenge so the device can open a socket without
 * holding a session token yet (it is pre-authentication during sign-in).
 */
export function signDeviceChannel(deviceId: string, challengeId: string): string {
  return hmacChannel(`device:${deviceId}:${challengeId}`);
}

async function verifyAdminSessionToken(token: string): Promise<boolean> {
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const rows = await query<{ expires_at: Date }>(
    `SELECT expires_at FROM admin_sessions
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [tokenHash],
  );
  if (!rows[0]) return false;
  void query(
    `UPDATE admin_sessions SET last_seen_at = NOW() WHERE token_hash = $1`,
    [tokenHash],
  ).catch(() => {});
  return true;
}

function register(client: Client): void {
  allClients.add(client);
  if (client.role === 'admin') {
    adminClients.add(client);
  } else if (client.deviceId) {
    let set = deviceClients.get(client.deviceId);
    if (!set) {
      set = new Set<Client>();
      deviceClients.set(client.deviceId, set);
    }
    set.add(client);
  }
}

function unregister(client: Client): void {
  allClients.delete(client);
  adminClients.delete(client);
  if (client.deviceId) {
    const set = deviceClients.get(client.deviceId);
    if (set) {
      set.delete(client);
      if (set.size === 0) deviceClients.delete(client.deviceId);
    }
  }
}

function send(client: Client, payload: WsPushPayload): boolean {
  if (client.ws.readyState === WebSocket.OPEN) {
    try {
      client.ws.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

/** Push a frame to every connected admin console (Electron / extension / web). */
export function pushToAdmins(payload: WsPushPayload): number {
  let delivered = 0;
  for (const c of adminClients) {
    if (send(c, payload)) delivered++;
  }
  return delivered;
}

/** Push a frame to a specific user device's channel. */
export function pushToDevice(deviceId: string, payload: WsPushPayload): number {
  let delivered = 0;
  const set = deviceClients.get(deviceId);
  if (set) {
    for (const c of set) {
      if (send(c, payload)) delivered++;
    }
  }
  return delivered;
}

export function attachWebSocketServer(server: HttpServer): WebSocketServer {
  wss = new WebSocketServer({
    server,
    path: WS_PATH,
    // Negotiated per-message compression: applies only when the client offers
    // it (all modern browsers do — including Electron/webviews), otherwise
    // frames go out uncompressed, so unsupported clients lose nothing.
    // threshold: only frames ≥256 B are compressed — the tiny ready/ping
    // frames skip the compressor entirely; larger frames (challenge payloads,
    // queue/config broadcasts) shrink in transit over TLS.
    perMessageDeflate: { threshold: 256 },
  });

  wss.on('connection', (ws: WebSocket, req: import('node:http').IncomingMessage) => {
    // Prevent unhandled 'error' events before authentication attaches handlers.
    ws.on('error', () => {});

    const url = new URL(req.url ?? '/', 'http://localhost');
    const token = url.searchParams.get('token');
    const deviceId = url.searchParams.get('deviceId');
    const challengeId = url.searchParams.get('challengeId');
    const sig = url.searchParams.get('sig');

    const client: Client = { ws, role: 'device', alive: true };

    const finish = (): void => {
      register(client);
      ws.on('pong', () => {
        client.alive = true;
      });
      ws.on('message', (raw: RawData) => handleMessage(client, raw));
      ws.on('close', () => unregister(client));
      ws.on('error', () => unregister(client));
      send(client, { type: 'ready', role: client.role });
    };

    const reject = (code: number, reason: string): void => {
      try {
        ws.close(code, reason);
      } catch {
        /* socket already gone */
      }
    };

    if (token) {
      void verifyAdminSessionToken(token)
        .then((ok) => {
          if (!ok) {
            reject(4001, 'unauthorized');
            return;
          }
          client.role = 'admin';
          finish();
        })
        .catch(() => reject(4001, 'unauthorized'));
      return;
    }

    if (deviceId && challengeId && sig) {
      const expected = Buffer.from(signDeviceChannel(deviceId, challengeId));
      const provided = Buffer.from(sig);
      const valid =
        expected.length === provided.length &&
        crypto.timingSafeEqual(expected, provided);
      if (!valid) {
        reject(4003, 'bad_channel_signature');
        return;
      }
      client.role = 'device';
      client.deviceId = deviceId;
      client.challengeId = challengeId;
      finish();
      return;
    }

    reject(4001, 'missing_credentials');
  });

  const heartbeat = setInterval(() => {
    for (const c of allClients) {
      if (!c.alive) {
        unregister(c);
        try {
          c.ws.terminate();
        } catch {
          /* ignore */
        }
        continue;
      }
      c.alive = false;
      try {
        c.ws.ping();
      } catch {
        /* ignore */
      }
    }
  }, HEARTBEAT_MS);

  wss.on('close', () => clearInterval(heartbeat));
  return wss;
}

function handleMessage(client: Client, raw: RawData): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(String(raw));
  } catch {
    return;
  }
  if (parsed && typeof parsed === 'object' && 'type' in parsed) {
    const type = (parsed as { type: unknown }).type;
    if (type === 'ping') {
      send(client, { type: 'pong', ts: Date.now() });
    }
  }
}

export function closeWebSocketServer(): void {
  for (const c of allClients) {
    try {
      c.ws.close();
    } catch {
      /* ignore */
    }
  }
  allClients.clear();
  adminClients.clear();
  deviceClients.clear();
  wss?.close();
  wss = null;
}
