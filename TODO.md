# SecureAuth delivery checklist

## Admin device OTP and short sessions
- [x] A newly installed or unknown admin device must submit an OTP before the console is usable.
- [x] OTP challenges expire quickly, are single-use, are rate limited, and are never returned in production API responses.
- [x] Successful verification creates a database-backed admin session that expires after 15 minutes.
- [x] Admin sessions can be inspected, revoked by logout, and rejected after expiry.

## Interaction-bound user MFA
- [x] Password sign-in creates a short-lived interaction session.
- [x] TOTP, WebAuthn, and backup-code verification can use that interaction session without an OIDC bearer token.
- [x] Consent is rejected until required MFA is completed.

## Admin console
- [x] Console has login, OTP challenge, protected routes, session countdown, and logout.
- [x] Existing management pages use the authenticated admin session token.

## Build and executable
- [x] All workspaces compile from the root build command.
- [x] Electron starts the compiled core and loads bundled UI assets.
- [x] Windows executable packaging is configured without machine-specific paths; the unpacked x64 executable is generated in this environment.
- [x] Linux packaging remains available for validation in this environment.

## PWA (standard users) — packages/ui
- [x] `manifest.json` with `display: standalone`, 192/512 icons, `start_url`, theme colors (Add to Home Screen on iOS/Chrome).
- [x] Service worker caches shell + static assets for offline viewing (official `vite-plugin-pwa` / Workbox).
- [x] Offline action queue in IndexedDB, auto-synced when `navigator.onLine` returns true.

## Native builds & hardware security (no root/jailbreak)
- [x] Windows: `electron-builder` NSIS x64 installer; offline admin token encrypted with Electron `safeStorage` (Windows DPAPI/TPM).
- [x] Android: `minSdkVersion` 26, signed `assembleRelease` APK; biometric keys StrongBox-backed (`setIsStrongBoxBacked(true)`, TEE fallback).
- [x] Android: HOTP secret encrypted by a StrongBox/TEE Android Keystore AES-256-GCM key (`HotpManager.kt`), zeroized after use.
- [x] iOS: Secure Enclave signing keys (`kSecAttrTokenIDSecureEnclave`); HOTP secret in Keychain behind `.biometryCurrentSet` (`HotpPlugin.swift`).

## Instant online/offline communication
- [x] WebSocket server in `packages/core` (`/ws`) with admin-session + HMAC device-channel auth.
- [x] Login / device-approval challenges pushed over WS the instant they are issued or decided (console + Electron embedded console subscribe).
- [x] Offline HOTP (RFC 4226) generator in native admin apps as the offline fallback.

## Zero-cost CI/CD (`.github/workflows/`)
- [x] Windows: self-signed PFX injected via secrets (or generated ephemerally) → `signtool`/electron-builder signs the EXE.
- [x] Android: Base64 `.keystore` secret decoded → Gradle release signing → verified with `apksigner`.
- [x] Chrome extension: `.crx` packed with a local `.pem` key.

## Monorepo strictness
- [x] `packages/schemas` exposes shared Zod API contracts; core validates sync/approval/push bodies against them.
- [x] `packages/core` handles idempotent offline sync via `Idempotency-Key` header + per-entry markers on the hash-chained ledger.

### Required GitHub Secrets (optional — pipelines fall back to ephemeral self-signed material)
- `WINDOWS_SIGNING_PFX_BASE64` — base64 of a self-signed `.pfx` (password via `WINDOWS_SIGNING_PASSWORD`, default `secureauth-selfsigned`).
- `ANDROID_KEYSTORE_BASE64` — base64 of the release `.keystore`; plus `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.
- `CRX_PRIVATE_KEY` — contents of the local `.pem` used to pack the CRX.
- `WS_CHANNEL_SECRET` (VPS env) — HMAC secret for device `/ws` channel signatures.
