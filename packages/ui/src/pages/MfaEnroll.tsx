/**
 * SecureAuth — MFA Enrollment Page
 * Enroll: TOTP, WebAuthn/USB, Biometric, Email OTP, SMS OTP
 */
import React, { useState } from 'react';
import {
  AuthCard, FieldInput, PrimaryButton,
  SecondaryButton, ErrorMsg, SuccessMsg, s,
} from '../components/AuthCard.js';
import {
  IconLock, IconKey, IconFingerprint, IconMail, IconSmartphone,
} from '../lib/icons.js';

type EnrollStep = 'choose' | 'totp_qr' | 'totp_verify' | 'webauthn' | 'biometric' | 'email' | 'sms' | 'usb' | 'done';

const isElectron = typeof window !== 'undefined' &&
  !!(window as unknown as { electronAPI?: unknown }).electronAPI;
const isNative = typeof (globalThis as unknown as { Capacitor?: { isNativePlatform: () => boolean } }).Capacitor !== 'undefined' &&
  (globalThis as unknown as { Capacitor: { isNativePlatform: () => boolean } }).Capacitor.isNativePlatform();

// Get auth headers — sends admin token if available, or empty for interaction-based auth
import {
  checkServerStatus, getServerConfig, authHeaders, apiUrl,
} from '../lib/connection.js';

export function MfaEnrollPage() {
  const [step, setStep]           = useState<EnrollStep>('choose');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [success, setSuccess]     = useState<string | null>(null);
  const [code, setCode]           = useState('');
  const [phone, setPhone]         = useState('');
  const [email, setEmail]         = useState('');
  // TOTP state
  const [totpSecret, setTotpSecret] = useState('');
  const [totpQr, setTotpQr]         = useState('');
  // USB key state
  const [usbKeyHex, setUsbKeyHex]   = useState('');
  // Backup codes
  const [backupCodes, setBackupCodes] = useState<string[]>([]);

  function reset(next: EnrollStep) {
    setStep(next); setCode(''); setError(null); setSuccess(null);
  }

  // ── TOTP ────────────────────────────────────────────────────
  const startTotpEnroll = async () => {
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/totp/bind'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
      });
      if (!res.ok) { const d = await res.json() as { error?: string }; setError(d.error ?? 'Failed'); return; }
      const data = await res.json() as { secret: string; qrCode: string };
      setTotpSecret(data.secret);
      setTotpQr(data.qrCode);
      setStep('totp_qr');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const verifyTotpEnroll = async () => {
    if (!code || code.replace(/\s/g, '').length !== 6) {
      setError('Enter the 6-digit code.'); return;
    }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/totp/verify'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ secret: totpSecret, code: code.replace(/\s/g, '') }),
      });
      const data = await res.json() as { success?: boolean; backupCodes?: string[]; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Invalid code.'); return; }
      setBackupCodes(data.backupCodes ?? []);
      setSuccess('Authenticator app enrolled!');
      setStep('done');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── WebAuthn ─────────────────────────────────────────────────
  const enrollWebAuthn = async () => {
    setError(null); setLoading(true);
    try {
      const { startRegistration } = await import('@simplewebauthn/browser');
      const beginRes = await fetch(apiUrl('/api/experience/mfa/webauthn/register/begin'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
      });
      if (!beginRes.ok) { setError('Failed to start registration.'); return; }
      const opts = await beginRes.json();
      const reg = await startRegistration({ optionsJSON: opts });
      const completeRes = await fetch(apiUrl('/api/experience/mfa/webauthn/register/complete'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify(reg),
      });
      const data = await completeRes.json() as { success?: boolean; error?: string };
      if (!completeRes.ok || !data.success) { setError(data.error ?? 'Registration failed.'); return; }
      setSuccess('Security key enrolled!');
      setStep('done');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'WebAuthn registration failed.');
    } finally { setLoading(false); }
  };

  // ── Biometric ────────────────────────────────────────────────
  const enrollBiometric = async () => {
    setError(null); setLoading(true);
    try {
      // Generate a deviceId and store it
      const deviceId = crypto.randomUUID();
      let publicKeySpkiB64: string;
      let algorithm: 'ES256' | 'RS256' = 'ES256';

      if (isElectron) {
        const eAPI = (window as unknown as {
          electronAPI: { biometricEnroll: (deviceId: string) => Promise<{ publicKey: string; algorithm: string }> }
        }).electronAPI;
        const result = await eAPI.biometricEnroll(deviceId);
        publicKeySpkiB64 = result.publicKey;
        algorithm = result.algorithm as 'ES256' | 'RS256';
      } else if (isNative) {
        // On Android/iOS the native plugin generates the key in Keystore/Secure Enclave
        const { BiometricAuth } = await import('@aparajita/capacitor-biometric-auth');
        await BiometricAuth.authenticate({ reason: 'Enroll biometric for SecureAuth' });
        // Key generation happens server-side via native-enroll endpoint
        const res = await fetch(apiUrl('/api/experience/mfa/biometric/native-enroll'), {
          method: 'POST', credentials: 'include',
          headers: authHeaders(),
          body: JSON.stringify({ deviceId, platform: (globalThis as unknown as { Capacitor: { getPlatform: () => string } }).Capacitor.getPlatform() }),
        });
        const d = await res.json() as { publicKey?: string };
        if (!d.publicKey) { setError('Native key generation failed.'); return; }
        publicKeySpkiB64 = d.publicKey;
      } else {
        // Web: use WebAuthn for platform authenticator enrollment
        await enrollWebAuthn();
        return;
      }

      const platform = isElectron ? 'windows'
        : (globalThis as unknown as { Capacitor: { getPlatform: () => string } }).Capacitor.getPlatform() as 'android' | 'ios';

      const res = await fetch(apiUrl('/api/experience/mfa/biometric/enroll'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({
          deviceId,
          publicKeySpkiB64,
          algorithm,
          platform,
          deviceName: navigator.userAgent.slice(0, 128),
        }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Biometric enrollment failed.'); return; }

      localStorage.setItem('secureauth_device_id', deviceId);
      setSuccess('Biometric enrolled successfully!');
      setStep('done');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Biometric enrollment failed.');
    } finally { setLoading(false); }
  };

  // ── USB Encryption Key ────────────────────────────────────────
  const generateUsbKey = async () => {
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/usb/generate'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
      });
      const data = await res.json() as { rawKeyHex?: string; error?: string };
      if (!res.ok || !data.rawKeyHex) { setError(data.error ?? 'Failed to generate key.'); return; }
      setUsbKeyHex(data.rawKeyHex);
      // Trigger download
      const blob = new Blob([data.rawKeyHex], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = 'secureauth-usb-key.txt'; a.click();
      URL.revokeObjectURL(url);
      setSuccess('Key generated and downloaded. Store this file on your USB drive. Confirm enrollment below.');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const confirmUsbEnroll = async () => {
    if (!usbKeyHex) { setError('Generate a key first.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/usb/enroll'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ rawKeyHex: usbKeyHex, label: 'USB Encryption Key' }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Enrollment failed.'); return; }
      setUsbKeyHex('');
      setSuccess('USB encryption key enrolled!');
      setStep('done');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── Email OTP enrollment ──────────────────────────────────────
  const enrollEmailOtp = async () => {
    if (!email) { setError('Enter your email address.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/enroll'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ method: 'email', identifier: email }),
      });
      if (!res.ok) { const d = await res.json() as { error?: string }; setError(d.error ?? 'Failed'); return; }
      setSuccess('Code sent to your email.');
      setStep('email');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const verifyEmailOtp = async () => {
    if (!code) { setError('Enter the code.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/enroll/verify'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ method: 'email', identifier: email, code }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Invalid code.'); return; }
      setSuccess('Email OTP enrolled!');
      setStep('done');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── SMS OTP enrollment ────────────────────────────────────────
  const enrollSmsOtp = async () => {
    if (!phone) { setError('Enter your phone number (e.g. +1234567890).'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/enroll'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ method: 'sms', identifier: phone }),
      });
      if (!res.ok) { const d = await res.json() as { error?: string }; setError(d.error ?? 'Failed'); return; }
      setSuccess('Code sent to your phone.');
      setStep('sms');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  const verifySmsOtp = async () => {
    if (!code) { setError('Enter the code.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/mfa/otp/enroll/verify'), {
        method: 'POST', credentials: 'include',
        headers: authHeaders(),
        body: JSON.stringify({ method: 'sms', identifier: phone, code }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Invalid code.'); return; }
      setSuccess('SMS OTP enrolled!');
      setStep('done');
    } catch { setError('Network error.'); } finally { setLoading(false); }
  };

  // ── Render ────────────────────────────────────────────────────
  if (step === 'choose') return (
    <AuthCard>
      <h1 style={s.title}>Set up 2-step verification</h1>
      <p style={s.subtitle}>Choose a method to protect your account</p>
      <ErrorMsg msg={error} />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <PrimaryButton loading={loading} onClick={startTotpEnroll}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconLock size={16}/></span>Authenticator app (TOTP)</PrimaryButton>
        <PrimaryButton onClick={() => reset('webauthn')}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconKey size={16}/></span>Security key / USB FIDO2</PrimaryButton>
        <PrimaryButton onClick={enrollBiometric}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconFingerprint size={16}/></span>Biometric ({isNative ? 'fingerprint/face' : isElectron ? 'Windows Hello' : 'passkey'})</PrimaryButton>
        <PrimaryButton onClick={() => reset('usb')}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconKey size={16}/></span>USB encryption key</PrimaryButton>
        <SecondaryButton onClick={() => reset('email')}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconMail size={16}/></span>Email OTP</SecondaryButton>
        <SecondaryButton onClick={() => reset('sms')}><span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconSmartphone size={16}/></span>SMS OTP</SecondaryButton>
      </div>
    </AuthCard>
  );

  if (step === 'totp_qr') return (
    <AuthCard>
      <h1 style={s.title}>Scan QR code</h1>
      <p style={s.subtitle}>Scan with Google Authenticator, Authy, or any TOTP app</p>
      <ErrorMsg msg={error} />
      {totpQr && <img src={totpQr} alt="TOTP QR code" style={{ width: '100%', borderRadius: 8, margin: '12px 0' }} />}
      <details style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 16 }}>
        <summary style={{ cursor: 'pointer' }}>Can't scan? Enter manually</summary>
        <code style={{ display: 'block', padding: 8, background: '#f5f5f7', borderRadius: 6, marginTop: 6, wordBreak: 'break-all' }}>
          {totpSecret}
        </code>
      </details>
      <PrimaryButton onClick={() => setStep('totp_verify')}>I've scanned it →</PrimaryButton>
    </AuthCard>
  );

  if (step === 'totp_verify') return (
    <AuthCard>
      <h1 style={s.title}>Verify authenticator</h1>
      <p style={s.subtitle}>Enter the 6-digit code from your app to confirm</p>
      <ErrorMsg msg={error} />
      <FieldInput label="Verification code" id="totp-enroll" type="text"
        value={code} onChange={setCode} placeholder="000 000" autoComplete="one-time-code" />
      <PrimaryButton loading={loading} onClick={verifyTotpEnroll}>Confirm enrollment</PrimaryButton>
      <SecondaryButton onClick={() => setStep('totp_qr')}>← Back</SecondaryButton>
    </AuthCard>
  );

  if (step === 'webauthn') return (
    <AuthCard>
      <h1 style={s.title}>Register security key</h1>
      <p style={s.subtitle}>Insert your security key or use a passkey. Your browser will prompt you.</p>
      <ErrorMsg msg={error} />
      <div style={{ textAlign: 'center', padding: '20px 0' }}><IconKey size={40} /></div>
      <PrimaryButton loading={loading} onClick={enrollWebAuthn}>Register security key</PrimaryButton>
      <SecondaryButton onClick={() => reset('choose')}>← Back</SecondaryButton>
    </AuthCard>
  );

  if (step === 'usb') return (
    <AuthCard>
      <h1 style={s.title}>USB encryption key</h1>
      <p style={s.subtitle}>Generate a key file to store on your USB drive</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      {!usbKeyHex
        ? <PrimaryButton loading={loading} onClick={generateUsbKey}>Generate &amp; download key</PrimaryButton>
        : <>
            <div style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 16 }}>
              Copy the downloaded file to your USB drive. Keep it safe — this is shown only once.
            </div>
            <PrimaryButton loading={loading} onClick={confirmUsbEnroll}>Confirm enrollment</PrimaryButton>
          </>}
      <SecondaryButton onClick={() => reset('choose')}>← Back</SecondaryButton>
    </AuthCard>
  );

  if (step === 'email') return (
    <AuthCard>
      <h1 style={s.title}>Email OTP</h1>
      <p style={s.subtitle}>Verify your email address to enroll</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      {!success
        ? <>
            <FieldInput label="Email address" id="enroll-email" type="email"
              value={email} onChange={setEmail} placeholder="you@example.com" />
            <PrimaryButton loading={loading} onClick={enrollEmailOtp}>Send verification code</PrimaryButton>
          </>
        : <>
            <FieldInput label="Verification code" id="enroll-email-code" type="text"
              value={code} onChange={setCode} placeholder="000000" autoComplete="one-time-code" />
            <PrimaryButton loading={loading} onClick={verifyEmailOtp}>Verify & enroll</PrimaryButton>
          </>}
      <SecondaryButton onClick={() => reset('choose')}>← Back</SecondaryButton>
    </AuthCard>
  );

  if (step === 'sms') return (
    <AuthCard>
      <h1 style={s.title}>SMS OTP</h1>
      <p style={s.subtitle}>Verify your phone number to enroll</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      {!success
        ? <>
            <FieldInput label="Phone number" id="enroll-phone" type="tel"
              value={phone} onChange={setPhone} placeholder="+1234567890" />
            <PrimaryButton loading={loading} onClick={enrollSmsOtp}>Send verification code</PrimaryButton>
          </>
        : <>
            <FieldInput label="Verification code" id="enroll-sms-code" type="text"
              value={code} onChange={setCode} placeholder="000000" autoComplete="one-time-code" />
            <PrimaryButton loading={loading} onClick={verifySmsOtp}>Verify & enroll</PrimaryButton>
          </>}
      <SecondaryButton onClick={() => reset('choose')}>← Back</SecondaryButton>
    </AuthCard>
  );

  // done
  return (
    <AuthCard>
      <div style={{ textAlign: 'center', padding: '32px 0' }}>
        <div style={{ fontSize: 48, marginBottom: 16 }}>✅</div>
        <h1 style={s.title}>Enrollment complete</h1>
        <SuccessMsg msg={success} />
        {backupCodes.length > 0 && (
          <div style={{ marginTop: 20, textAlign: 'left' }}>
            <p style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
              Save these backup codes — shown only once:
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
              {backupCodes.map(c => (
                <code key={c} style={{ padding: '4px 8px', background: '#f5f5f7',
                  borderRadius: 4, fontSize: 13, letterSpacing: 1 }}>{c}</code>
              ))}
            </div>
          </div>
        )}
        <div style={{ marginTop: 24 }}>
          <PrimaryButton onClick={() => reset('choose')}>Enroll another method</PrimaryButton>
        </div>
      </div>
    </AuthCard>
  );
}
