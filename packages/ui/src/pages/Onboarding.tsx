/**
 * SecureAuth — First-Run Onboarding Page
 * Guides new users through device registration with admin approval.
 * No tutorials needed — the UI itself IS the guide.
 */
import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AuthCard, FieldInput, PrimaryButton, SecondaryButton,
  ErrorMsg, SuccessMsg, s,
} from '../components/AuthCard.js';
import {
  IconShield, IconShieldCheck, IconCheckCircle, IconKey, IconFingerprint,
  IconUsb, IconLock, IconMail, IconSmartphone, IconActivity, IconUser,
} from '../lib/icons.js';
import { apiUrl } from '../lib/connection.js';

type Step = 'welcome' | 'credentials' | 'pending' | 'approved' | 'mfa_setup' | 'complete';

export function OnboardingPage() {
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>('welcome');
  const [email, setEmail]           = useState('');
  const [password, setPassword]     = useState('');
  const [deviceName, setDeviceName] = useState('');
  const [requestId, setRequestId]   = useState('');
  const [enrollmentToken, setEnrollmentToken] = useState('');
  const [deviceId, setDeviceId]     = useState('');
  const [mfaMethod, setMfaMethod]  = useState('');
  const [error, setError]           = useState<string | null>(null);
  const [info, setInfo]             = useState<string | null>(null);
  const [loading, setLoading]       = useState(false);

  // Detect platform
  const platform = typeof navigator !== 'undefined'
    ? (navigator.userAgent.includes('Win') ? 'windows'
    : navigator.userAgent.includes('Mac') ? 'macos'
    : navigator.userAgent.includes('Android') ? 'android'
    : navigator.userAgent.includes('iPhone') ? 'ios'
    : navigator.userAgent.includes('Linux') ? 'linux'
    : 'web')
    : 'web';

  useEffect(() => {
    // Generate or load device ID
    let did = localStorage.getItem('sa_device_id');
    if (!did) {
      did = crypto.randomUUID();
      localStorage.setItem('sa_device_id', did);
    }
    setDeviceId(did);
    setDeviceName(`${platform}-${did.slice(0, 8)}`);
  }, []);

  // Poll for approval when pending
  useEffect(() => {
    if (step !== 'pending' || !requestId) return;
    const poll = async () => {
      try {
        const res = await fetch(apiUrl(`/api/onboarding/status/${requestId}`));
        const data = await res.json() as { status?: string; enrollmentToken?: string };
        if (data.status === 'approved' && data.enrollmentToken) {
          setEnrollmentToken(data.enrollmentToken);
          setStep('mfa_setup');
          setInfo('Admin approved your device. Set up 2-step verification to complete onboarding.');
        } else if (data.status === 'rejected') {
          setError('Your request was rejected by an administrator.');
          setStep('credentials');
        }
      } catch { /* retry next interval */ }
    };
    void poll();
    const t = setInterval(poll, 5000);
    return () => clearInterval(t);
  }, [step, requestId]);

  async function startOnboarding(e: React.FormEvent) {
    e.preventDefault();
    if (!email || !password) { setError('Email and password are required.'); return; }
    setError(null); setInfo(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/onboarding/start'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, deviceName, platform }),
      });
      const data = await res.json() as {
        status?: string; requestId?: string; error?: string; message?: string;
      };
      if (!res.ok) {
        setError(data.error === 'invalid_credentials' ? 'Invalid email or password.' : data.error ?? 'Failed');
        return;
      }
      if (data.status === 'skip') {
        // Already trusted — go to sign-in
        navigate('/sign-in');
        return;
      }
      if (data.status === 'pending_approval' && data.requestId) {
        setRequestId(data.requestId);
        setStep('pending');
        setInfo('Waiting for admin approval. An administrator has been notified.');
      }
    } catch { setError('Network error. Check your connection.'); }
    finally { setLoading(false); }
  }

  async function completeOnboarding(method: string) {
    setMfaMethod(method);
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(apiUrl(`/api/onboarding/complete/${requestId}`), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enrollmentToken, deviceId, mfaMethod: method }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError(data.error ?? 'Failed to complete'); return; }
      setStep('complete');
    } catch { setError('Network error.'); }
    finally { setLoading(false); }
  }

  // ── Welcome ────────────────────────────────────────────────
  if (step === 'welcome') return (
    <AuthCard>
      <div style={{ textAlign: 'center', marginBottom: 24 }}>
        <div style={{ width: 56, height: 56, borderRadius: 16, margin: '0 auto 16px',
          background: 'linear-gradient(135deg, var(--brand), var(--brand-dark))',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          boxShadow: '0 8px 24px rgba(97,57,245,.4)' }}>
          <IconShield size={28} color="#fff" strokeWidth={2} />
        </div>
        <h1 style={{ ...s.title, textAlign: 'center' }}>Welcome to SecureAuth</h1>
        <p style={{ ...s.subtitle, textAlign: 'center' }}>
          This device needs to be registered before you can sign in.
        </p>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 24 }}>
        {[
          { icon: <IconUser size={18} />, text: 'Enter your SecureAuth credentials' },
          { icon: <IconShieldCheck size={18} />, text: 'An administrator approves your device' },
          { icon: <IconLock size={18} />, text: 'Set up 2-step verification' },
          { icon: <IconCheckCircle size={18} />, text: 'You are ready to sign in' },
        ].map((item, i) => (
          <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 16px',
            background: 'var(--surface-2)', borderRadius: 'var(--radius)', fontSize: 13, color: 'var(--text-2)' }}>
            <span style={{ color: 'var(--brand)', flexShrink: 0 }}>{item.icon}</span>
            <span>{item.text}</span>
          </div>
        ))}
      </div>
      <PrimaryButton onClick={() => setStep('credentials')}>Get Started</PrimaryButton>
      <div style={{ ...s.footer, marginTop: 16 }}>
        Already have a trusted device?{' '}
        <a href="/sign-in" style={s.link}>Sign in directly</a>
      </div>
    </AuthCard>
  );

  // ── Credentials ────────────────────────────────────────────
  if (step === 'credentials') return (
    <AuthCard>
      <h1 style={s.title}>Verify your identity</h1>
      <p style={s.subtitle}>Enter your SecureAuth credentials to request device access</p>
      <ErrorMsg msg={error} />
      <form onSubmit={startOnboarding} noValidate>
        <FieldInput label="Email" id="onb-email" type="email"
          value={email} onChange={setEmail} placeholder="you@example.com" autoComplete="email" />
        <FieldInput label="Password" id="onb-pass" type="password"
          value={password} onChange={setPassword} placeholder="••••••••" autoComplete="current-password" />
        <FieldInput label="Device name" id="onb-device" type="text"
          value={deviceName} onChange={setDeviceName} placeholder="My laptop" />
        <PrimaryButton loading={loading}>Request Access</PrimaryButton>
      </form>
      <SecondaryButton onClick={() => setStep('welcome')}>Back</SecondaryButton>
    </AuthCard>
  );

  // ── Pending ─────────────────────────────────────────────────
  if (step === 'pending') return (
    <AuthCard>
      <div style={{ textAlign: 'center', padding: '20px 0' }}>
        <div style={{ width: 48, height: 48, borderRadius: '50%', border: '3px solid var(--brand)',
          borderTopColor: 'transparent', display: 'inline-block', animation: 'spin 1s linear infinite',
          marginBottom: 16 }} />
        <h1 style={{ ...s.title, textAlign: 'center' }}>Waiting for approval</h1>
        <p style={{ ...s.subtitle, textAlign: 'center' }}>
          An administrator has been notified about your device request.
          This page will update automatically once approved.
        </p>
        <SuccessMsg msg={info} />
        <div style={{ marginTop: 16, fontSize: 12, color: 'var(--muted)' }}>
          Device: {deviceName} · Request ID: {requestId.slice(0, 8)}…
        </div>
      </div>
    </AuthCard>
  );

  // ── MFA Setup ──────────────────────────────────────────────
  if (step === 'mfa_setup') return (
    <AuthCard>
      <h1 style={s.title}>Set up 2-step verification</h1>
      <p style={s.subtitle}>Your device is approved. Choose a verification method to protect your account.</p>
      <SuccessMsg msg={info} />
      <ErrorMsg msg={error} />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <MfaOption icon={<IconLock size={18} />} title="Authenticator App" desc="Google Authenticator, Authy — scan QR code"
          onClick={() => navigate('/mfa/enroll')} onPick={() => completeOnboarding('totp')} loading={loading} />
        <MfaOption icon={<IconFingerprint size={18} />} title="Biometric" desc="Fingerprint, Face ID, Windows Hello"
          onClick={() => completeOnboarding('biometric')} loading={loading} />
        <MfaOption icon={<IconUsb size={18} />} title="USB Key" desc="Hardware security key or encryption USB"
          onClick={() => completeOnboarding('usb_key')} loading={loading} />
        <MfaOption icon={<IconMail size={18} />} title="Email OTP" desc="Get codes by email"
          onClick={() => completeOnboarding('email_otp')} loading={loading} />
      </div>
      <SecondaryButton onClick={() => completeOnboarding('skip')}>Skip for now</SecondaryButton>
    </AuthCard>
  );

  // ── Complete ───────────────────────────────────────────────
  return (
    <AuthCard>
      <div style={{ textAlign: 'center', padding: '24px 0' }}>
        <div style={{ width: 56, height: 56, borderRadius: '50%',
          background: 'var(--success-bg)', display: 'inline-flex',
          alignItems: 'center', justifyContent: 'center', marginBottom: 16 }}>
          <IconCheckCircle size={28} color="var(--success)" strokeWidth={2} />
        </div>
        <h1 style={{ ...s.title, textAlign: 'center' }}>You are all set</h1>
        <p style={{ ...s.subtitle, textAlign: 'center' }}>
          Your device is registered and ready. You can now sign in to SecureAuth.
        </p>
        <PrimaryButton onClick={() => navigate('/sign-in')}>Sign In</PrimaryButton>
      </div>
    </AuthCard>
  );
}

function MfaOption({ icon, title, desc, onClick, loading }: {
  icon: React.ReactNode; title: string; desc: string;
  onClick: () => void; loading?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      disabled={loading}
      style={{
        display: 'flex', alignItems: 'center', gap: 12,
        padding: '14px 16px', borderRadius: 'var(--radius)',
        border: '1.5px solid var(--border)', background: 'var(--surface)',
        cursor: loading ? 'wait' : 'pointer', textAlign: 'left',
        transition: 'all 150ms', opacity: loading ? 0.6 : 1,
      }}
    >
      <span style={{ color: 'var(--brand)', flexShrink: 0 }}>{icon}</span>
      <div>
        <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--text)' }}>{title}</div>
        <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>{desc}</div>
      </div>
    </button>
  );
}
