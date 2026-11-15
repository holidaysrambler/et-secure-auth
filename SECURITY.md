# Security

How SecureAuth protects your organization: the cryptography, the key handling,
the transport, the audit trail, and what SecureAuth does not protect against.
Everything here reflects the actual implementation in this repository. File
paths are given so you can check every claim against the code.

## Reporting a vulnerability

If you think you found a security issue, please report it privately first:

- Preferred: [GitHub private vulnerability reporting](https://github.com/etside/et-secure-auth/security/advisories/new)

Please do not open a public issue for anything that could put users at risk
before a fix is out. This is a self-hosted project; reports are taken seriously
and credited.

## The short version

SecureAuth is a **server-hosted OIDC identity provider** (unlike a local
authenticator vault, it has a server, accounts, and a tamper-evident audit
ledger). User and admin secrets are never stored in plaintext:

- Passwords and backup codes are hashed with **Argon2id** (memory-hard).
- TOTP/HOTP shared secrets are encrypted at rest with **AES-256-GCM**.
- On devices, secrets are wrapped by **OS hardware**: Android StrongBox/TEE
  Keystore, iOS Secure Enclave + Keychain, Windows DPAPI (`safeStorage`).
- Session tokens are 32-byte random values stored only as **SHA-256 hashes**.
- The audit log is a **SHA-256 hash-chained ledger** — any tampering breaks the
  chain and is detectable.
- All cross-network traffic runs over **TLS**; real-time push over WebSocket is
  authenticated with **HMAC-SHA256** channel signatures.
- Native admin apps generate **offline HOTP** (RFC 4226) so approvals work with
  no network.

## Data at rest

Code: `packages/core/src/utils/password.ts`, `packages/core/src/mfa/totp.ts`,
`packages/core/src/ledger/chain.ts`

- **Passwords**: Argon2id (v1.3 via the `argon2` binding), **64 MiB memory,
  t=3** (`ARGON2_OPTIONS` in `password.ts`). This is stronger than the common
  19 MiB default and than Tokn's 46 MiB vault parameters.
- **Backup codes**: Argon2id at 19 MiB / t=2 (`backupCodes.ts`) — lighter on
  purpose because codes are high-entropy, not human-chosen.
- **TOTP secrets**: encrypted with AES-256-GCM under a 32-byte key from
  `SECURE_AUTH_ENCRYPTION_KEY` (random 96-bit IV, 128-bit tag) — `totp.ts`.
- **Session tokens**: generated with `crypto.randomBytes(32)` and persisted only
  as a SHA-256 hash (`admin_sessions.token_hash`) — a leaked database row cannot
  be replayed as a session. See `adminAuth.ts`, `middleware/auth.ts`.
- **Audit ledger**: append-only SHA-256 chain (`entry_hash` links to
  `prev_hash`) — `ledger/chain.ts` (`verifyChain()` detects any mutation).

### Secrets on user/admin devices (OS hardware only — no root/jailbreak)

- **Android** (`native-src/android/HotpManager.kt`, `BiometricManager.kt`):
  the HOTP secret is encrypted with an AES-256-GCM key generated in the
  **Android Keystore**, preferring **StrongBox** (`setIsStrongBoxBacked(true)`,
  API 28+) with TEE fallback. Biometric signing keys require
  `setUserAuthenticationRequired(true)`. The plaintext secret is zeroized with
  `Arrays.fill` immediately after each HOTP computation.
- **iOS** (`native-src/ios/HotpPlugin.swift`, `BiometricPlugin.swift`): the
  HOTP secret lives in the **Keychain** behind `.biometryCurrentSet` with
  `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`; signing keys use the
  **Secure Enclave**. Reading the secret requires Face ID / Touch ID.
- **Windows / Electron** (`electron/src/main.ts`): the offline admin token is
  encrypted with Electron **`safeStorage`** (DPAPI / TPM) before it is written
  to disk; plaintext only exists in memory during use.

## Transport and real-time push

Code: `packages/core/src/ws/server.ts`, `packages/core/src/middleware/security.ts`

- Production traffic is **TLS-terminated** (Nginx reverse proxy / Docker path in
  `infra/nginx.conf`), which now proxies `/ws` with `HTTP/1.1` + `Upgrade`
  headers so the WebSocket actually upgrades. HSTS is enabled when
  `NODE_ENV=production` (`helmet` in `index.ts`).
- The **WebSocket channel** (`/ws`) authenticates one of two ways:
  - **Admin clients** pass a session token; the server checks it against
    `admin_sessions` (SHA-256 hash, unexpired, unrevoked) with a timing-safe
    comparison.
  - **Devices** pass a per-challenge **HMAC-SHA256** signature
    (`signDeviceChannel()`), keyed by `WS_CHANNEL_SECRET`, valid only for that
    pending challenge. Signature comparison is `timingSafeEqual`.
- **Offline sync** (`POST /api/audit/sync`) is idempotent via an
  `Idempotency-Key` header plus per-entry dedupe markers, so a flaky/retried
  connection can never double-append to the hash-chained ledger.
- Frames may be compressed with **`permessage-deflate`** — negotiated per
  connection, so only clients that support it get compressed frames and
  everyone else falls back to uncompressed (`ws/server.ts`).

### Abuse / brute-force controls

Code: `packages/core/src/middleware/security.ts`

- Burst limiter: 20 requests/second per IP.
- Strict limiter on login/OTP/MFA endpoints: **10 requests per 15 minutes**.
- Dedicated brute-force protection on credential endpoints.
- `helmet` sets CSP, `X-Frame-Options: DENY`, `nosniff`, and referrer policy.

## Device approval (second factor for remote sign-in)

Code: `packages/core/src/mfa/deviceApproval.ts`, `packages/core/src/routes/signIn.ts`

- An untrusted/unknown device is **blocked** at sign-in until an admin approves
  it, via **push number-matching** (fastest, 2-minute TTL), **TOTP**, or
  **email OTP** — so a user on a different network cannot sign in unattended.
- Approvals are pushed in real time to admin consoles and to the waiting device
  over WebSocket, with offline HOTP as the fallback when there is no network.

## App hardening

- **Screenshot protection**: the Android app injects **`FLAG_SECURE`** into
  `MainActivity` during the build (`build-android.yml`), keeping HOTP codes,
  approval numbers and page content out of the recents preview and blocking
  screen capture.
- `webContentsDebuggingEnabled` is `false` for Android release
  (`capacitor.config.ts`).
- Android release is **signed** (`assembleRelease` + `apksigner verify`); the
  CI uses a Base64 keystore from secrets or an ephemeral self-signed key
  (zero-cost).

## Threat model

SecureAuth is designed to protect against:

- **Theft of a locked device or its storage.** Device secrets are wrapped by
  StrongBox/TEE/Secure Enclave/DPAPI; the plaintext is never persisted.
- **Tampering with the audit trail.** The hash chain breaks on any mutation.
- **Replay / double-processing of offline syncs.** Idempotency-Key + entry
  markers make retries safe.
- **Network eavesdropping and injection.** TLS in transit; WS channels are
  HMAC-signed with timing-safe comparison.
- **Online credential brute force.** Argon2id + strict per-IP rate limits.
- **Clickjacking / basic web injection.** Helmet CSP, `X-Frame-Options: DENY`.
- **An unattended unknown device signing in from another network.** The admin
  device-approval gate blocks it until an admin approves.

SecureAuth does **not** protect against:

- **A compromised device.** On a rooted, jailbroken, or malware-infected phone
  or computer, an attacker with enough privilege can read process memory or
  tamper with the app. Keystore / Secure Enclave / DPAPI guarantees no longer
  hold. (SecureAuth intentionally requires **no root/jailbreak** and does not
  claim to detect or resist a fully compromised host.)
- **An attacker with an unlocked device, a valid admin session, or the ability
  to coerce a biometric unlock.** Whoever can already use the session sees what
  the session can see.
- **Weak passwords.** Argon2id slows guessing; it cannot make a guessable
  password strong.
- **Compromise of the services you log into.** SecureAuth secures the second
  factor and the sign-in gate, nothing beyond it.
- **Server/DB compromise.** This is a hosted IdP — the server necessarily holds
  TOTP encryption keys and validates sessions. Protect the host and
  `DATABASE_URL` / `SECURE_AUTH_ENCRYPTION_KEY`.

## Known limitations

- **No third-party audit yet.** Primitives are standard (Argon2id, AES-256-GCM,
  SHA-256, RFC 6238/4226, WebAuthn via `@simplewebauthn/server`) rather than
  hand-rolled, and this document exists to make review easy.
- **Memory zeroing is best effort.** Kotlin/JS runtimes are garbage-collected;
  copies of secrets can survive in memory despite deliberate `Arrays.fill`.
- **Browser storage encryption is origin-bound and best effort.** The admin
  token and the offline queues are AES-256-GCM encrypted at rest via Web
  Crypto, with a non-extractable key in IndexedDB
  (`packages/ui/src/lib/secureStore.ts`, mirrored in `packages/console/src/lib`)
  — but `crypto.subtle` only exists in a **secure context**: over plain
  `http://` (e.g. a LAN-IP deployment) the browser withholds the API and
  values are stored in plaintext exactly as before. Anyone who can run code
  *in the origin* (XSS) can ask the browser to decrypt; client-side encryption
  protects storage dumps/backups, not a compromised page. The *server* never
  stores these values in plaintext, and the token is validated (not trusted)
  on every request. A native app or extension is stronger here.
- **WebSocket channel uses a static HMAC secret** (`WS_CHANNEL_SECRET`), so it
  has no forward secrecy; it is mitigated by per-challenge signatures, timing
  safe comparison, and TLS in transit. Set a strong secret in production — if
  unset, a hardcoded default is used (`ws/server.ts`).
- **iOS has no screenshot-prevention API.** Android's `FLAG_SECURE` has no iOS
  equivalent, so codes on iOS cannot be technically blocked from screenshots
  (only discouraged/obscured in the app switcher). This is an OS limitation.
- **CI code-signing certs are self-signed / ephemeral** (zero-cost path), so
  downloaded EXE/APK artifacts show an untrusted publisher until you supply
  your own PFX/keystore via GitHub Secrets.

## Cryptography

| Purpose | Primitive |
|---|---|
| Password hashing | Argon2id v1.3, 64 MiB, t=3 |
| Backup-code hashing | Argon2id v1.3, 19 MiB, t=2 |
| TOTP secret at rest | AES-256-GCM, random 96-bit IV, 128-bit tag |
| Session tokens | 32-byte random, stored as SHA-256 hash |
| Audit ledger | SHA-256 hash chain (append-only) |
| Device HOTP secret (Android) | AES-256-GCM under StrongBox/TEE Keystore key |
| Device HOTP secret (iOS) | Keychain `.biometryCurrentSet`, Secure Enclave keys |
| Electron offline token | Electron `safeStorage` (DPAPI/TPM) |
| Admin token + offline queues (browser) | AES-256-GCM (Web Crypto), non-extractable key in IndexedDB — secure contexts only, plaintext fallback otherwise |
| WebSocket admin auth | Session token, SHA-256 lookup, timing-safe compare |
| WebSocket device auth | HMAC-SHA256 per-challenge channel signature |
| Transport | TLS (reverse proxy), HSTS in production |
| WebAuthn | `@simplewebauthn/server`, `expectedOrigin`/`RP_ID` bound |
| OTP generation | TOTP (RFC 6238) / HOTP (RFC 4226), SHA-1 |
| Password KDF (offline) | Argon2id (same as above) |
