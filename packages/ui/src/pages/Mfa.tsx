/**
 * SecureAuth — MFA Verification Page
 * Supports: TOTP, WebAuthn/FIDO2/USB, Biometric, Email OTP, SMS OTP, Backup codes
 * Platforms: Web, Electron (Windows Hello/Touch ID), Android & iOS (Capacitor)
 */
import React, { useState, useEffect } from 'react';
import {
  AuthCard, FieldInput, PrimaryButton,
  SecondaryButton, ErrorMsg, SuccessMsg, s,
} from '../components/AuthCard.js';
import {
  IconLock, IconKey, IconFingerprint, IconUsb,
  IconMail, IconSmartphone, IconShieldCheck,
  IconCheckCircle, IconAlertTriangle,
} from '../lib/icons.js';
import {
  checkServerStatus, getServerConfig, authHeaders, apiUrl,
} from '../lib/connection.js';
import { roleFrom, destinationFor, isExplicitRedirect, appHref } from '../lib/routing.js';

type MfaMethod = 'choose' | 'totp' | 'webauthn' | 'biometric' | 'email_otp' | 'sms_otp' | 'backup';

const isElectron = typeof window !== 'undefined' &&
  !!(window as unknown as { electronAPI?: unknown }).electronAPI;
const isNative = typeof (globalThis as unknown as { Capacitor?: { isNativePlatform: () => boolean } }).Capacitor !== 'undefined' &&
  (globalThis as unknown as { Capacitor: { isNativePlatform: () => boolean } }).Capacitor.isNativePlatform();
const nativePlatform: string = typeof (globalThis as unknown as { Capacitor?: { getPlatform: () => string } }).Capacitor !== 'undefined'
  ? (globalThis as unknown as { Capacitor: { getPlatform: () => string } }).Capacitor.getPlatform()
  : 'web';

async function completeMfa(interactionUid: string, redirectUri: string) {
  const res = await fetch(apiUrl('/api/experience/sign-in/consent'), {
    method: 'POST',
    headers: authHeaders(),
    credentials: 'include',
    body: JSON.stringify({ interactionUid }),
  });
  let roles: string[] = [];
  try {
    const data = await res.json() as { role_names?: string[] };
    roles = data.role_names ?? [];
  } catch { /* older backend without roles — fall back to user dashboard */ }
  if (roles.length) localStorage.setItem('sa_roles', JSON.stringify(roles));
  const destination = isExplicitRedirect(redirectUri)
    ? redirectUri
    : destinationFor(roleFrom(roles));
  // Full-page navigation must include the router basename (/app); a bare
  // "/admin" is fetched from the static host and 404s.
  window.location.href = appHref(destination);
}

export function MfaPage() {
  const params         = new URLSearchParams(window.location.search);
  const interactionUid = params.get('interaction_uid') ?? '';
  const redirectUri    = params.get('redirect_uri') ?? '/';
  const factors        = (params.get('factors') ?? '').split(',').filter(Boolean);

  const autoStep = (factors.length === 1 ? factorToStep(factors[0]!) : 'choose') as MfaMethod;
  const [step, setStep]       = useState<MfaMethod>(autoStep);
  const [code, setCode]       = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [otpSent, setOtpSent] = useState(false);
  const [countdown, setCountdown] = useState(0);

  useEffect(() => {
    if (countdown <= 0) return;
    const t = setTimeout(() => setCountdown(c => c - 1), 1000);
    return () => clearTimeout(t);
  }, [countdown]);

  function factorToStep(f: string): MfaMethod {
    const map: Record<string, MfaMethod> = {
      Totp: 'totp', WebAuthn: 'webauthn', UsbToken: 'webauthn',
      Biometric: 'biometric', EmailOtp: 'email_otp',
      SmsOtp: 'sms_otp', BackupCode: 'backup',
    };
    return map[f] ?? 'backup';
  }

  function reset(next: MfaMethod) {
    setStep(next); setCode(''); setError(null); setSuccess(null); setOtpSent(false);
  }

  // ── TOTP ────────────────────────────────────────────────────
  const verifyTotp = async () => {
    if (!code || code.replace(/\s/g, '').length !== 6) {
      setError('Enter the 6-digit code from your authenticator app.'); return;
    }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/totp/validate'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        credentials: 'include',
        body: JSON.stringify({ code: code.replace(/\s/g, '') }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError('Invalid code. Try again.'); return; }
      await completeMfa(interactionUid, redirectUri);
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── WebAuthn / USB FIDO2 ─────────────────────────────────────
  const verifyWebAuthn = async () => {
    setError(null); setLoading(true);
    try {
      const { startAuthentication } = await import('@simplewebauthn/browser');
      const beginRes = await fetch(apiUrl('/api/experience/mfa/webauthn/authenticate/begin'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({}),
      });
      if (!beginRes.ok) { setError('Failed to start security key authentication.'); return; }
      const opts = await beginRes.json();
      const assertion = await startAuthentication({ optionsJSON: opts });
      const verifyRes = await fetch(apiUrl('/api/experience/mfa/webauthn/authenticate/complete'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify(assertion),
      });
      const data = await verifyRes.json() as { success?: boolean };
      if (!verifyRes.ok || !data.success) { setError('Security key authentication failed.'); return; }
      await completeMfa(interactionUid, redirectUri);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Security key authentication failed.');
    } finally { setLoading(false); }
  };

  // ── Biometric ────────────────────────────────────────────────
  const verifyBiometric = async () => {
    setError(null); setLoading(true);
    try {
      const deviceId = localStorage.getItem('secureauth_device_id');
      if (!deviceId) { setError('No biometric device enrolled on this device. Please enroll first.'); return; }

      const challengeRes = await fetch(apiUrl('/api/experience/mfa/biometric/challenge'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({ deviceId }),
      });
      if (!challengeRes.ok) { setError('Failed to get biometric challenge.'); return; }
      const { challenge } = await challengeRes.json() as { challenge: string };

      let signature: string;

      if (isElectron) {
        const eAPI = (window as unknown as { electronAPI: { biometricSign: (c: string) => Promise<string> } }).electronAPI;
        signature = await eAPI.biometricSign(challenge);
      } else if (isNative && nativePlatform === 'android') {
        const { BiometricAuth } = await import('@aparajita/capacitor-biometric-auth');
        await BiometricAuth.authenticate({ reason: 'Sign in to SecureAuth' });
        // After biometric passes, sign challenge with Android Keystore key
        const res = await fetch(apiUrl('/api/experience/mfa/biometric/native-sign'), {
          method: 'POST', credentials: 'include',
          headers: authHeaders(),
          body: JSON.stringify({ deviceId, challenge }),
        });
        const d = await res.json() as { signature?: string };
        if (!d.signature) { setError('Native signing failed.'); return; }
        signature = d.signature;
      } else if (isNative && nativePlatform === 'ios') {
        const { BiometricAuth } = await import('@aparajita/capacitor-biometric-auth');
        await BiometricAuth.authenticate({ reason: 'Sign in to SecureAuth' });
        const res = await fetch(apiUrl('/api/experience/mfa/biometric/native-sign'), {
          method: 'POST', credentials: 'include',
          headers: authHeaders(),
          body: JSON.stringify({ deviceId, challenge }),
        });
        const d = await res.json() as { signature?: string };
        if (!d.signature) { setError('Native signing failed.'); return; }
        signature = d.signature;
      } else {
        // Web: use WebAuthn platform authenticator (Touch ID in Safari, Windows Hello in Chrome)
        const { startAuthentication } = await import('@simplewebauthn/browser');
        const beginRes = await fetch(apiUrl('/api/experience/mfa/webauthn/authenticate/begin'), {
          method: 'POST', credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
          body: JSON.stringify({ userVerification: 'required', authenticatorType: 'platform' }),
        });
        const opts = await beginRes.json();
        const assertion = await startAuthentication({ optionsJSON: opts });
        signature = JSON.stringify(assertion);
      }

      const verifyRes = await fetch(apiUrl('/api/experience/mfa/biometric/verify'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({ deviceId, signature }),
      });
      const data = await verifyRes.json() as { success?: boolean; error?: string };
      if (!verifyRes.ok || !data.success) { setError(data.error ?? 'Biometric verification failed.'); return; }
      await completeMfa(interactionUid, redirectUri);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Biometric authentication failed.');
    } finally { setLoading(false); }
  };

  // ── Email / SMS OTP ──────────────────────────────────────────
  const sendOtp = async (method: 'email' | 'sms') => {
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/send'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({ method }),
      });
      if (!res.ok) {
        const d = await res.json() as { error?: string };
        setError(d.error ?? 'Failed to send OTP.'); return;
      }
      setOtpSent(true); setCountdown(60);
      setSuccess(`Code sent via ${method === 'email' ? 'email' : 'SMS'}.`);
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const verifyOtp = async (method: 'email' | 'sms') => {
    if (!code || code.length < 6) { setError('Enter the 6-digit code.'); return; }
    setError(null); setSuccess(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/verify'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({ method, code: code.replace(/\s/g, '') }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError('Invalid or expired code.'); return; }
      await completeMfa(interactionUid, redirectUri);
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── Backup ───────────────────────────────────────────────────
  const verifyBackup = async () => {
    if (!code) { setError('Enter your backup code.'); return; }
    setError(null); setLoading(true);
    try {
      const normalised = code.replace(/[\s-]/g, '').toUpperCase();
      const res = await fetch(apiUrl('/api/experience/mfa/backup-codes/verify'), {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        body: JSON.stringify({ code: normalised }),
      });
      const data = await res.json() as { success?: boolean; remainingCodes?: number };
      if (!res.ok || !data.success) { setError('Invalid backup code.'); return; }

      // Cache SHA-256 of this code for true-offline fallback on this device
      try {
        const msgBuffer = new TextEncoder().encode(normalised);
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        const hashHex = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
        localStorage.setItem('sa_backup_code_hash', hashHex);
      } catch { /* non-fatal */ }

      if ((data.remainingCodes ?? 10) <= 3) {
        setSuccess(`Only ${data.remainingCodes} backup codes left. Regenerate soon.`);
        setTimeout(() => completeMfa(interactionUid, redirectUri), 2000); return;
      }
      await completeMfa(interactionUid, redirectUri);
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const other = factors.length > 1
    ? <SecondaryButton onClick={() => reset('choose')}>Try another method</SecondaryButton>
    : null;

  // ── Method chooser ───────────────────────────────────────────
  if (step === 'choose') return (
    <AuthCard>
      <h1 style={s.title}>2-step verification</h1>
      <p style={s.subtitle}>Choose your verification method</p>
      <ErrorMsg msg={error} />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {factors.includes('Totp') && (
          <PrimaryButton onClick={() => reset('totp')}>
            <BtnIcon><IconLock size={16} /></BtnIcon> Authenticator app <Chip>6-digit code</Chip>
          </PrimaryButton>
        )}
        {(factors.includes('WebAuthn') || factors.includes('UsbToken')) && (
          <PrimaryButton onClick={() => reset('webauthn')}>
            <BtnIcon><IconKey size={16} /></BtnIcon> Security key / USB token <Chip>FIDO2</Chip>
          </PrimaryButton>
        )}
        {factors.includes('Biometric') && (
          <PrimaryButton onClick={() => reset('biometric')}>
            <BtnIcon><IconFingerprint size={16} /></BtnIcon> Biometric <Chip>{isNative ? nativePlatform : isElectron ? 'Windows Hello' : 'Passkey'}</Chip>
          </PrimaryButton>
        )}
        {factors.includes('EmailOtp') && (
          <PrimaryButton onClick={() => reset('email_otp')}>
            <BtnIcon><IconMail size={16} /></BtnIcon> Email OTP <Chip>code to inbox</Chip>
          </PrimaryButton>
        )}
        {factors.includes('SmsOtp') && (
          <PrimaryButton onClick={() => reset('sms_otp')}>
            <BtnIcon><IconSmartphone size={16} /></BtnIcon> SMS OTP <Chip>code to phone</Chip>
          </PrimaryButton>
        )}
        {factors.includes('BackupCode') && (
          <SecondaryButton onClick={() => reset('backup')}>
            <BtnIcon><IconKey size={16} /></BtnIcon> Use a backup code
          </SecondaryButton>
        )}
      </div>
    </AuthCard>
  );

  if (step === 'totp') return (
    <AuthCard>
      <h1 style={s.title}>Authenticator app</h1>
      <p style={s.subtitle}>Enter the 6-digit code from your authenticator app</p>
      <ErrorMsg msg={error} />
      <FieldInput label="Verification code" id="totp" type="text"
        value={code} onChange={setCode} placeholder="000 000" autoComplete="one-time-code" />
      <PrimaryButton loading={loading} onClick={verifyTotp}>Verify</PrimaryButton>
      {other}
    </AuthCard>
  );

  if (step === 'webauthn') return (
    <AuthCard>
      <h1 style={s.title}>Security key / USB token</h1>
      <p style={s.subtitle}>Insert your security key and tap it, or use a passkey</p>
      <ErrorMsg msg={error} />
      <InfoBox icon={<IconKey size={18} />}>Your browser will show a secure device prompt.</InfoBox>
      <PrimaryButton loading={loading} onClick={verifyWebAuthn}>Authenticate with security key</PrimaryButton>
      {other}
    </AuthCard>
  );

  if (step === 'biometric') return (
    <AuthCard>
      <h1 style={s.title}>Biometric authentication</h1>
      <p style={s.subtitle}>
        {isNative ? 'Use fingerprint or face to authenticate'
          : isElectron ? 'Use Windows Hello or Touch ID'
          : 'Use your device biometric or passkey'}
      </p>
      <ErrorMsg msg={error} />
      <InfoBox icon={<IconFingerprint size={18} />}>Your device will prompt for biometric verification.</InfoBox>
      <PrimaryButton loading={loading} onClick={verifyBiometric}>
        {isNative ? 'Authenticate with Biometric'
          : isElectron ? 'Use Windows Hello / Touch ID'
          : 'Use Passkey / Biometric'}
      </PrimaryButton>
      {other}
    </AuthCard>
  );

  if (step === 'email_otp') return (
    <AuthCard>
      <h1 style={s.title}>Email verification</h1>
      <p style={s.subtitle}>We'll send a 6-digit code to your email</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      {!otpSent
        ? <PrimaryButton loading={loading} onClick={() => sendOtp('email')}>Send code</PrimaryButton>
        : <>
            <FieldInput label="Verification code" id="email-otp" type="text"
              value={code} onChange={setCode} placeholder="000000" autoComplete="one-time-code" />
            <PrimaryButton loading={loading} onClick={() => verifyOtp('email')}>Verify</PrimaryButton>
            <ResendRow countdown={countdown} onResend={() => sendOtp('email')} />
          </>}
      {other}
    </AuthCard>
  );

  if (step === 'sms_otp') return (
    <AuthCard>
      <h1 style={s.title}>SMS verification</h1>
      <p style={s.subtitle}>We'll send a 6-digit code to your phone</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      {!otpSent
        ? <PrimaryButton loading={loading} onClick={() => sendOtp('sms')}>Send SMS code</PrimaryButton>
        : <>
            <FieldInput label="Verification code" id="sms-otp" type="text"
              value={code} onChange={setCode} placeholder="000000" autoComplete="one-time-code" />
            <PrimaryButton loading={loading} onClick={() => verifyOtp('sms')}>Verify</PrimaryButton>
            <ResendRow countdown={countdown} onResend={() => sendOtp('sms')} />
          </>}
      {other}
    </AuthCard>
  );

  // backup
  return (
    <AuthCard>
      <h1 style={s.title}>Backup code</h1>
      <p style={s.subtitle}>Enter one of your saved backup codes</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      <FieldInput label="Backup code" id="backup" type="text"
        value={code} onChange={setCode} placeholder="XXXXXXXX" autoComplete="off" />
      <PrimaryButton loading={loading} onClick={verifyBackup}>Verify</PrimaryButton>
      {other}
    </AuthCard>
  );
}

function Chip({ children }: { children: React.ReactNode }) {
  return (
    <span style={{ marginLeft: 8, fontSize: 11, fontWeight: 400, opacity: 0.7,
      background: 'rgba(255,255,255,0.18)', borderRadius: 4, padding: '1px 6px' }}>
      {children}
    </span>
  );
}

function BtnIcon({ children }: { children: React.ReactNode }) {
  return <span style={{display: 'inline-flex', alignItems: 'center', marginRight: 6}}>{children}</span>;
}

function InfoBox({ icon, children }: { icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <div style={{textAlign: 'center', margin: '20px 0', padding: '14px 18px',
      borderRadius: 12, background: 'var(--brand-light)', color: 'var(--brand)', fontSize: 13, fontWeight: 500}}>
      {icon && <span style={{display: 'inline-flex', alignItems: 'center', marginRight: 8, verticalAlign: 'middle'}}>{icon}</span>}
      {children}
    </div>
  );
}

function ResendRow({ countdown, onResend }: { countdown: number; onResend: () => void }) {
  return (
    <div style={{ textAlign: 'center', marginTop: 12, fontSize: 13, color: '#8e8e93' }}>
      {countdown > 0
        ? `Resend in ${countdown}s`
        : <button style={{ background: 'none', border: 'none', color: 'var(--brand)',
            cursor: 'pointer', fontSize: 13 }} onClick={onResend}>Resend code</button>}
    </div>
  );
}
