import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, SecondaryButton, ErrorMsg, s } from '../components/AuthCard.js';

type MfaStep = 'choose' | 'totp' | 'webauthn' | 'backup';

export function MfaPage() {
  const navigate = useNavigate();
  const params = new URLSearchParams(window.location.search);
  const interactionUid = params.get('interaction_uid') ?? '';
  const rawFactors     = params.get('factors') ?? '';
  const factors        = rawFactors.split(',').filter(Boolean);

  const [step, setStep]           = useState<MfaStep>(factors.length === 1 ? factorToStep(factors[0]!) : 'choose');
  const [code, setCode]           = useState('');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);

  function factorToStep(f: string): MfaStep {
    if (f === 'Totp')     return 'totp';
    if (f === 'WebAuthn') return 'webauthn';
    return 'backup';
  }

  const verifyTotp = async () => {
    if (!code || code.length !== 6) { setError('Enter the 6-digit code from your authenticator app.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch('/api/experience/mfa/totp/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        credentials: 'include',
        body: JSON.stringify({ code }),
      });
      const data = await res.json() as { success?: boolean; error?: string };
      if (!res.ok || !data.success) { setError('Invalid code. Please try again.'); return; }

      // Complete consent
      await fetch('/api/experience/sign-in/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });
      window.location.href = params.get('redirect_uri') ?? '/';
    } catch {
      setError('Network error. Please try again.');
    } finally { setLoading(false); }
  };

  const verifyBackupCode = async () => {
    if (!code) { setError('Enter your backup code.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch('/api/experience/mfa/backup-codes/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        credentials: 'include',
        body: JSON.stringify({ code }),
      });
      const data = await res.json() as { success?: boolean; error?: string; remainingCodes?: number };
      if (!res.ok || !data.success) { setError('Invalid backup code. Please try again.'); return; }
      await fetch('/api/experience/sign-in/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });
      window.location.href = params.get('redirect_uri') ?? '/';
    } catch {
      setError('Network error.');
    } finally { setLoading(false); }
  };

  if (step === 'choose') {
    return (
      <AuthCard>
        <h1 style={s.title}>2-step verification</h1>
        <p style={s.subtitle}>Choose your verification method</p>
        <ErrorMsg msg={error} />
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {factors.includes('Totp') && (
            <PrimaryButton onClick={() => setStep('totp')}>
              Authenticator app <span style={{ opacity: .7, fontWeight: 400 }}>· 6-digit code</span>
            </PrimaryButton>
          )}
          {factors.includes('WebAuthn') && (
            <PrimaryButton onClick={() => setStep('webauthn')}>
              Security key or passkey <span style={{ opacity: .7, fontWeight: 400 }}>· device prompt</span>
            </PrimaryButton>
          )}
          {factors.includes('BackupCode') && (
            <SecondaryButton onClick={() => setStep('backup')}>
              Use a backup code
            </SecondaryButton>
          )}
        </div>
      </AuthCard>
    );
  }

  if (step === 'totp') {
    return (
      <AuthCard>
        <h1 style={s.title}>Authenticator app</h1>
        <p style={s.subtitle}>Enter the 6-digit code from your app</p>
        <ErrorMsg msg={error} />
        <FieldInput
          label="Verification code" id="totp-code" type="text"
          value={code} onChange={setCode}
          placeholder="000 000" autoComplete="one-time-code"
        />
        <PrimaryButton loading={loading} onClick={verifyTotp}>Verify</PrimaryButton>
        {factors.length > 1 && (
          <SecondaryButton onClick={() => { setStep('choose'); setError(null); setCode(''); }}>
            Try another method
          </SecondaryButton>
        )}
        {factors.includes('BackupCode') && (
          <div style={{ textAlign: 'center', marginTop: 16, fontSize: 13 }}>
            <button
              style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13 }}
              onClick={() => { setStep('backup'); setError(null); setCode(''); }}
            >
              Use a backup code instead
            </button>
          </div>
        )}
      </AuthCard>
    );
  }

  if (step === 'backup') {
    return (
      <AuthCard>
        <h1 style={s.title}>Backup code</h1>
        <p style={s.subtitle}>Enter one of your saved backup codes</p>
        <ErrorMsg msg={error} />
        <FieldInput
          label="Backup code" id="backup-code" type="text"
          value={code} onChange={setCode}
          placeholder="XXXX XXXX" autoComplete="off"
        />
        <PrimaryButton loading={loading} onClick={verifyBackupCode}>Verify</PrimaryButton>
        {factors.length > 1 && (
          <SecondaryButton onClick={() => { setStep('choose'); setError(null); setCode(''); }}>
            Try another method
          </SecondaryButton>
        )}
      </AuthCard>
    );
  }

  // WebAuthn — browser handles via native API
  return (
    <AuthCard>
      <h1 style={s.title}>Security key</h1>
      <p style={s.subtitle}>Insert your security key or use a passkey</p>
      <ErrorMsg msg={error} />
      <div style={{ textAlign: 'center', margin: '24px 0', padding: 18, borderRadius: 12, background: '#f5f3ff', color: 'var(--brand)', fontSize: 13, fontWeight: 600 }}>Your browser will open a secure device prompt.</div>
      <PrimaryButton
        loading={loading}
        onClick={async () => {
          setError(null); setLoading(true);
          try {
            const beginRes = await fetch('/api/experience/mfa/webauthn/authenticate/begin', {
              method: 'POST', credentials: 'include',
              headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
              body: JSON.stringify({}),
            });
            const opts = await beginRes.json() as PublicKeyCredentialRequestOptionsJSON;
            // Browser WebAuthn API (types from @simplewebauthn/types)
            const { startAuthentication } = await import('@simplewebauthn/browser');
            const assertion = await startAuthentication({ optionsJSON: opts });
            const verifyRes = await fetch('/api/experience/mfa/webauthn/authenticate/complete', {
              method: 'POST', credentials: 'include',
              headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
              body: JSON.stringify(assertion),
            });
            const data = await verifyRes.json() as { success?: boolean };
            if (!verifyRes.ok || !data.success) { setError('Authentication failed.'); return; }
            await fetch('/api/experience/sign-in/consent', {
              method: 'POST', credentials: 'include',
              headers: { 'Content-Type': 'application/json', 'X-Interaction-Uid': interactionUid },
              body: JSON.stringify({ interactionUid }),
            });
            window.location.href = params.get('redirect_uri') ?? '/';
          } catch (err) {
            setError(err instanceof Error ? err.message : 'WebAuthn failed.');
          } finally { setLoading(false); }
        }}
      >
        Authenticate with security key
      </PrimaryButton>
      {factors.length > 1 && (
        <SecondaryButton onClick={() => { setStep('choose'); setError(null); }}>
          Try another method
        </SecondaryButton>
      )}
    </AuthCard>
  );
}

// Type shim for WebAuthn options
interface PublicKeyCredentialRequestOptionsJSON { challenge: string }
