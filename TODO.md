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
