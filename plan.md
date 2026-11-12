# SecureAuth upgrade plan

## Goal
Deliver a buildable SecureAuth desktop application with an OTP-gated admin console, short-lived admin sessions, interaction-bound MFA, and reliable Electron packaging.

## Design
- **Style options:** security operations cockpit (0.06); quiet enterprise identity console (0.07); dark command-center utility (0.05).
- **Chosen movement:** quiet enterprise identity console with a restrained dark rail and light data workspace.
- **Core principles:** explicit security state, short feedback loops, no secrets in client code, and auditable administrative actions.
- **Color philosophy:** violet is reserved for trusted actions and current navigation; neutral surfaces keep identity data legible; red/amber communicate revocation and risk.
- **Layout paradigm:** persistent navigation rail with focused task surfaces and compact tables/cards rather than dense dashboards.
- **Signature elements:** trust badges, session countdown, and one-time-secret warning panels.
- **Interaction:** first-time device access always starts with an OTP challenge; successful verification creates a 15-minute admin session.
- **Animation:** only subtle loading and countdown transitions; no decorative motion in security-critical screens.
- **Typography:** system UI stack, semibold headings, monospace IDs/tokens.
- **Brand essence:** a self-hosted identity control plane for teams that need visible, time-bounded access. Direct, calm, accountable.
- **Brand voice:** “Verify this device before continuing.” and “This session expires in 15 minutes.”
- **Wordmark:** SA monogram in a rounded square, used as a trust anchor in the rail and desktop shell.
- **Signature brand color:** Secure violet #6139F5.

## Implementation approach
- Add database-backed admin OTP challenges, device registrations, and opaque short-lived admin sessions.
- Extend bearer middleware to validate admin session tokens and preserve existing OIDC JWT support.
- Bind sign-in MFA routes to the interaction session instead of requiring an unavailable bearer token.
- Add admin console login/guard/logout and session-expiry handling.
- Fix shared workspace compilation, Electron runtime paths, and packaging scripts.

## Project structure
- `packages/core`: Express API, PostgreSQL schema, sign-in/MFA, admin auth, management APIs.
- `packages/ui`: end-user sign-in and MFA experience.
- `packages/console`: protected admin console.
- `electron`: desktop process, local core boot, windows, and packaging.
- `infra`: Docker and reverse-proxy deployment.
