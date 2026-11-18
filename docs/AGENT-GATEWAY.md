# Agent Policy Gateway

Short-lived, scoped, revocable tokens for AI agents. Binds `127.0.0.1:8891`.

## Design
- Tokens are RS256 JWTs (`iss=agent-policy-gateway`, `sub=agent_id`, `scope[]`, `jti`, `exp`). Default TTL 900s, capped at 86400s.
- Signing keypair: `/home/reeha/agent-gateway/keys/{private,public}.pem`, private mode 0600, public JWKS at `GET /.well-known/jwks.json`.
- Admin authorization (both supported):
  1. `X-Gateway-Admin: <token>` — token generated locally into `.env` (0600), compared by SHA-256 + constant time.
  2. `Authorization: Bearer <SecureAuth JWT>` with `admin`/`superadmin` role (service-account path).
- Every issuance/revocation/denial is appended to the local audit log **and** to the Watchtower `security_events` table via a dedicated scoped SecureAuth session token (also in `.env`, 0600).

## Endpoints
| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | none | liveness |
| GET | `/.well-known/jwks.json` | none | public verification keys |
| POST | `/api/agent/token` | admin | issue scoped JWT |
| POST | `/api/agent/introspect` | none | `{active, scope, agent}` |
| POST | `/api/agent/revoke` | admin | revoke by `jti` |
| GET | `/api/agent/audit` | admin | append-only event log |

## MausBot adapter integration
`adapter.py` prefers a gateway JWT (verified via introspection) over the legacy shared `mbapp_` token. Legacy use remains supported as a **logged fallback** — each use appends to `~/mausbot-adapter/legacy-use.log`; rotate it when all clients carry scoped tokens. A revoked JWT fails immediately (introspection returns `active:false`).

## Zero-knowledge endpoints added to Core
- `POST /api/auth/srp/verifier` — store SRP-6a verifier (already-owned account only)
- `POST /api/auth/srp/initiate` → `{salt, B, session}`
- `POST /api/auth/srp/verify` → `{sessionToken, roles}`
- `POST/GET /api/security/events` — Watchtower append + RBAC-scoped read
- `POST /api/recovery/emergency-kit` → 8 one-time codes, hashed at rest, shown once
- `POST /api/recovery/emergency-kit/verify` → session
- `POST /api/admin/roles/assign` — superadmin-governed role change, audited

Hybrid migration: existing Argon2 accounts compute the verifier only on next successful password login, from the transient plaintext password — never from the stored hash. No shared "bypass" credential exists; recovery is only via Emergency Kit.

## Verification performed
- SRP-6a client/server handshake (verifier 512 hex, proof verified, M2 issued)
- Emergency Kit: 8 generated → one verified → session issued
- Watchtower: events emitted for kit generation/use and gateway issuance
- Gateway: issue → introspect(active) → revoke → introspect(inactive)
- Adapter: JWT 200, no token 401, revoked JWT 401, legacy token 200 + logged
