# engineersTech SecureAuth

Custom OIDC/MFA/RBAC identity platform. Multi-tenant, multi-device, Logto-inspired.

## Architecture

```
packages/
  core/       — Express + OIDC provider + MFA (TOTP, WebAuthn, backup codes) + RBAC
  ui/         — Sign-in / Sign-up / MFA React app
  console/    — Admin console React app
  schemas/    — Shared Zod schemas
  shared/     — Shared utilities
electron/     — Desktop app (wraps core + ui + console)
android/      — Capacitor Android project
infra/        — Docker, Nginx config
```

## GitHub Actions Builds

| Workflow | Trigger | Output |
|---|---|---|
| `build-windows.yml` | push to main / tag | `SecureAuth-Setup.exe` (NSIS installer) |
| `build-linux.yml` | push to main / tag | `SecureAuth-1.x.x.AppImage` |
| `build-android.yml` | push to main / tag | `app-debug.apk` / `app-release.apk` |
| `build-crx.yml` | push to main / tag | `SecureAuth-extension.zip` + `SecureAuth.crx` |
| `deploy-vps.yml` | push to main | SSH deploy to Tailscale VPS `100.124.118.90` |

Artifacts are available under **Actions → workflow run → Artifacts**.
Tagged releases (`v1.0.0`) auto-upload to GitHub Releases.

> GitHub Actions is currently unavailable for this private repository, so
> releases are built on the VPS instead (below).

## Building a release on the VPS

Everything is scripted, so a release is three commands in the repository root:

```bash
./scripts/build-windows.sh     # signed NSIS installer (UAC, SecureAuthCore service)
./scripts/build-android.sh     # signed release APK (stable keystore in ~/.secureauth)
./scripts/build-downloads.sh   # downloads/: stable aliases, SecureAuth-All.zip,
                               # SHA256SUMS.txt and latest.json
```

`build-windows.sh` needs `wine64`, `osslsigncode` and the dependencies in
`electron/` (`cd electron && npm install`). Signing material is generated once
and never committed:

| File | Purpose |
|---|---|
| `electron/cert.pfx` | self-signed code-signing certificate (`SECUREAUTH_PFX_PASSWORD`, default `secureauth-selfsigned`) |
| `~/.secureauth/secureauth.keystore` | Android release key — must be stable or upgrades fail |

The Windows installer is **per-machine**: it declares `requireAdministrator`, so
Windows shows the UAC consent dialog, and it registers the `SecureAuthCore`
Windows service (WinSW, LocalSystem, `127.0.0.1:3001`, config in
`%ProgramData%\SecureAuth\.env`). SecureAuth never asks for Windows credentials.

## Hosted deployment

`https://secureauth.daddyai.online` is served by nginx from the VPS:
`/` is the landing page, `/app/` the PWA, `/console/` the admin console,
`/downloads/` the release artifacts (immutable, cached by the Cloudflare edge)
and `/api` `/oidc` `/ws` `/health` proxy to the core on `127.0.0.1:3001`.
The site config lives in `infra/nginx/secureauth.conf`.

## Required GitHub Secrets

Go to: **Settings → Secrets and variables → Actions → New repository secret**

### Core (always required)
| Secret | Value |
|---|---|
| _(none required for basic builds)_ | GITHUB_TOKEN is automatic |

### Android Release Signing (optional — debug APK works without these)
| Secret | How to get |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | `base64 -w0 your-keystore.jks` |
| `ANDROID_KEYSTORE_PASSWORD` | Your keystore password |
| `ANDROID_KEY_ALIAS` | Your key alias |
| `ANDROID_KEY_PASSWORD` | Your key password |

Generate a keystore:
```bash
keytool -genkey -v -keystore secureauth.jks -alias secureauth \
  -keyalg RSA -keysize 2048 -validity 10000
```

### Chrome Extension Signing (optional — ZIP works without it)
| Secret | How to get |
|---|---|
| `CRX_PRIVATE_KEY` | Generate: `openssl genrsa 2048 > crx.pem`, paste contents |

### Tailscale VPS Deploy
| Secret | How to get |
|---|---|
| `TAILSCALE_OAUTH_CLIENT_ID` | Tailscale Admin → Settings → OAuth clients → New client |
| `TAILSCALE_OAUTH_SECRET` | From the same OAuth client creation |
| `VPS_SSH_PRIVATE_KEY` | Your SSH private key that has access to `100.124.118.90` |

**Tailscale OAuth client setup:**
1. Go to https://login.tailscale.com/admin/settings/oauth
2. Create a new OAuth client with `devices:read` scope and tag `tag:ci`
3. Copy the Client ID and Secret into repo secrets

## Local Development

```bash
# 1. Copy and fill environment
cp .env.example .env

# 2. Start PostgreSQL (Docker)
cd infra && docker-compose up -d db && cd ..

# 3. Install and migrate
npm install
npm run db:migrate

# 4. Start all services
npm run dev
# core  → http://localhost:3001
# ui    → http://localhost:3000
# console → http://localhost:3002
```

## Tailscale VPS Access

VPS: `100.124.118.90` (wearimpressive-vps on Tailscale)

```bash
# SSH into VPS over Tailscale
ssh root@100.124.118.90

# Check service status
systemctl status secureauth-core

# View auth activity logs
journalctl -u secureauth-core -f
# or
tail -f /opt/et-secure-auth/logs/audit.log
```

## Device Authorization Flow

The OAuth device flow allows a second device (phone/TV/CLI) to request access:

1. Device visits `/device` and gets a user code
2. User approves on their primary device (or via the browser extension notification)
3. Device polls and receives tokens on approval
4. All events are recorded in the audit log (`packages/core/src/routes/auditLog.ts`)
