// ============================================================
// SecureAuth — Database Schemas & Type Definitions
// Mirrors Logto's @logto/schemas approach:
//   users, applications, organizations, roles, permissions,
//   MFA factors, audit logs, sign-in sessions
// ============================================================

// ── User ─────────────────────────────────────────────────────
export type UserStatus = 'active' | 'suspended' | 'pending';
export type MfaPolicy  = 'optional' | 'mandatory' | 'adaptive';

export interface User {
  id: string;
  username: string | null;
  primaryEmail: string | null;
  primaryPhone: string | null;
  passwordEncrypted: string | null;    // Argon2id hash
  passwordEncryptionMethod: 'Argon2i' | 'Argon2id' | null;
  name: string | null;
  avatar: string | null;
  roleNames: string[];                 // legacy flat list; real RBAC via user_roles table
  customData: Record<string, unknown>;
  identities: Record<string, Identity>;
  lastSignInAt: number | null;         // Unix ms
  createdAt: number;
  updatedAt: number;
  status: UserStatus;
  isSuspended: boolean;
  mfaVerifiedAt: number | null;
}

export interface Identity {
  userId: string;
  details: Record<string, unknown>;
}

// ── Application (OAuth 2.1 client) ───────────────────────────
export type ApplicationType = 'SPA' | 'Traditional' | 'Native' | 'MachineToMachine';

export interface Application {
  id: string;             // client_id
  secret: string;         // client_secret (hashed in DB)
  name: string;
  description: string | null;
  type: ApplicationType;
  oidcClientMetadata: OidcClientMetadata;
  customClientMetadata: CustomClientMetadata;
  createdAt: number;
}

export interface OidcClientMetadata {
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  logoUri?: string;
  applicationType?: string;
  tokenEndpointAuthMethod?: string;
}

export interface CustomClientMetadata {
  corsAllowedOrigins?: string[];
  idTokenTtl?: number;         // seconds
  refreshTokenTtlInDays?: number;
  rotateRefreshToken?: boolean;
  alwaysIssueRefreshToken?: boolean;
  backchannelLogoutUri?: string;
}

// ── API Resource ─────────────────────────────────────────────
export interface ApiResource {
  id: string;
  name: string;
  indicator: string;         // unique URI, e.g. https://api.yourapp.com/v1
  accessTokenTtl: number;    // seconds, default 3600
  isDefault: boolean;
  createdAt: number;
}

export interface Scope {
  id: string;
  resourceId: string;
  name: string;              // e.g. read:users, manage:billing
  description: string | null;
  createdAt: number;
}

// ── RBAC ─────────────────────────────────────────────────────
export type RoleType = 'User' | 'MachineToMachine';

export interface Role {
  id: string;
  name: string;
  description: string | null;
  type: RoleType;
  isDefault: boolean;
  createdAt: number;
}

export interface RoleScope {
  roleId: string;
  scopeId: string;
  createdAt: number;
}

export interface UserRole {
  userId: string;
  roleId: string;
  createdAt: number;
}

// ── Organization (multi-tenant) ───────────────────────────────
export interface Organization {
  id: string;
  name: string;
  description: string | null;
  customData: Record<string, unknown>;
  mfaPolicy: MfaPolicy;
  requireMfa: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface OrganizationRole {
  id: string;
  organizationId: string;
  name: string;
  description: string | null;
  type: RoleType;
  createdAt: number;
}

export interface OrganizationMember {
  organizationId: string;
  userId: string;
  createdAt: number;
}

export interface OrganizationMemberRole {
  organizationId: string;
  userId: string;
  roleId: string;
  createdAt: number;
}

export interface OrganizationScope {
  id: string;
  name: string;              // org-level permission, e.g. invite:member
  description: string | null;
  createdAt: number;
}

export interface OrganizationRoleScope {
  organizationRoleId: string;
  scopeId: string;
  createdAt: number;
}

// ── MFA Factors ───────────────────────────────────────────────
export type MfaFactorType = 'Totp' | 'WebAuthn' | 'BackupCode';

export interface MfaFactor {
  id: string;
  userId: string;
  type: MfaFactorType;
  createdAt: number;
  updatedAt: number;
  // Type-specific payloads (stored encrypted at rest)
  totpSecret?: string;                 // base32 TOTP secret
  webAuthnCredentialId?: string;       // base64url credential ID
  webAuthnPublicKey?: string;          // COSE public key, base64
  webAuthnCounter?: number;            // replay counter
  webAuthnTransports?: string[];
  webAuthnAaguid?: string;             // authenticator AAGUID
  backupCodes?: string[];              // hashed backup codes
}

// ── Sign-in Experience ────────────────────────────────────────
export interface SignInExperience {
  id: 'default';
  color: BrandingColor;
  branding: Branding;
  termsOfUseUrl: string | null;
  privacyPolicyUrl: string | null;
  languageInfo: LanguageInfo;
  signIn: SignIn;
  signUp: SignUp;
  socialSignInConnectorTargets: string[];
  mfa: MfaSettings;
  passwordPolicy: PasswordPolicy;
}

export interface BrandingColor { primaryColor: string; isDarkModeEnabled: boolean; darkPrimaryColor: string }
export interface Branding { logoUrl?: string; darkLogoUrl?: string; favicon?: string; companyName?: string }
export interface LanguageInfo { autoDetect: boolean; fallbackLanguage: string }
export interface SignIn { methods: SignInMethod[] }
export interface SignInMethod { identifier: 'username' | 'email' | 'phone' | 'social'; password: boolean; verificationCode: boolean; isPasswordPrimary: boolean }
export interface SignUp { identifiers: Array<'username' | 'email' | 'phone'>; password: boolean; verify: boolean }
export interface MfaSettings { factors: MfaFactorType[]; policy: MfaPolicy }
export interface PasswordPolicy { minLength: number; minCharacterTypes: number; rejectUserInfo: boolean; rejectCommonPasswords: boolean }

// ── Audit Log ─────────────────────────────────────────────────
export type AuditLogResult = 'Success' | 'Error';

export interface AuditLog {
  id: string;
  interactionId: string;
  key: string;              // e.g. Interaction.SignIn.Submit, User.MfaFactor.Create
  payload: Record<string, unknown>;
  createdAt: number;
  userId: string | null;
  applicationId: string | null;
  sessionId: string | null;
  ip: string | null;
  userAgent: string | null;
  result: AuditLogResult;
}

// ── Verification ──────────────────────────────────────────────
export type VerificationType = 'Password' | 'EmailVerificationCode' | 'PhoneVerificationCode' | 'Social' | 'Totp' | 'WebAuthn' | 'BackupCode';
export type VerificationStatus  = 'pending' | 'verified' | 'expired';

export interface VerificationRecord {
  id: string;
  userId: string | null;
  type: VerificationType;
  status: VerificationStatus;
  identifier: string | null;
  createdAt: number;
  expiresAt: number;
  verifiedAt: number | null;
}

// ── Connector ─────────────────────────────────────────────────
export type ConnectorType = 'Social' | 'Email' | 'Sms';

export interface Connector {
  id: string;
  connectorId: string;         // e.g. google, github, twilio
  name: string;
  description: string | null;
  type: ConnectorType;
  config: Record<string, unknown>;  // provider-specific config (encrypted)
  metadata: ConnectorMetadata;
  syncProfile: boolean;
  createdAt: number;
}

export interface ConnectorMetadata {
  id: string;
  target: string;
  platform: 'Universal' | 'Web' | 'Native' | null;
  name: Record<string, string>;
  logo: string;
  logoDark: string | null;
  description: Record<string, string>;
  readme: string;
}

// ── Zod API contracts (shared request/response validation) ───
export * from './api.js';
