/**
 * SecureAuth — Sign-In Page
 * Handles online sign-in via VPS and graceful offline detection.
 */
import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, SecondaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';

const API = '/api/experience/sign-in';

export function SignInPage() {
  const navigate = useNavigate();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword]     = useState('');
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState<string | null>(null);
  const [serverDown, setServerDown] = useState(false);

  const params         = new URLSearchParams(window.location.search);
  const interactionUid = params.get('interaction_uid') ?? crypto.randomUUID();

  // Check server reachability on mount
  useEffect(() => {
    fetch('/health', { signal: AbortSignal.timeout(3000) })
      .then(r => setServerDown(!r.ok))
      .catch(() => setServerDown(true));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identifier || !password) { setError('Please fill in all fields.'); return; }
    setError(null); setLoading(true);

    try {
      // 1. Init session
      const initRes = await fetch(`${API}/init`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });
      if (!initRes.ok) {
        const d = await initRes.json() as { error?: string };
        throw new Error(d.error ?? 'Failed to start session.');
      }

      // 2. Submit password
      const passRes = await fetch(`${API}/password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid, identifier, password }),
      });
      const passData = await passRes.json() as {
        status?: string; nextStep?: string;
        enrolledFactors?: string[]; error?: string; userId?: string;
      };

      if (!passRes.ok) {
        setError(
          passData.error === 'invalid_credentials'
            ? 'Incorrect email or password.'
            : passData.error === 'session_expired_or_not_found'
            ? 'Session expired. Please try again.'
            : passData.error ?? 'Sign-in failed.'
        );
        return;
      }

      // 3. MFA required?
      if (passData.nextStep === 'mfa' || passData.status === 'mfa_required') {
        const factors = (passData.enrolledFactors ?? []).join(',');
        navigate(`/mfa?interaction_uid=${interactionUid}&factors=${factors}&redirect_uri=${encodeURIComponent(params.get('redirect_uri') ?? '/')}`);
        return;
      }

      // 4. Complete consent
      const consentRes = await fetch(`${API}/consent`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });
      const consentData = await consentRes.json() as { status?: string; error?: string; enrolledFactors?: string[] };

      if (!consentRes.ok) {
        if (consentData.error === 'mfa_required') {
          // MFA mandatory but not yet prompted — redirect
          const factors = (consentData.enrolledFactors ?? []).join(',');
          navigate(`/mfa?interaction_uid=${interactionUid}&factors=${factors}&redirect_uri=${encodeURIComponent(params.get('redirect_uri') ?? '/')}`);
          return;
        }
        throw new Error(consentData.error ?? 'Failed to complete sign-in.');
      }

      // 5. Done
      const redirectUri = params.get('redirect_uri') ?? '/';
      window.location.href = redirectUri;
    } catch (err) {
      if (err instanceof TypeError && err.message.includes('fetch')) {
        setServerDown(true);
        setError('Cannot reach the server. Check your connection.');
      } else {
        setError(err instanceof Error ? err.message : 'Sign-in failed.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>Welcome back</h1>
      <p style={s.subtitle}>Sign in to your account</p>

      {serverDown && (
        <div style={{ padding: '10px 14px', borderRadius: 8, background: '#fff8e6',
          border: '1px solid #ffe0a0', fontSize: 13, color: '#7a5000', marginBottom: 16 }}>
          ⚠ Server unreachable. Check your network or VPS connection.
          <div style={{ marginTop: 8 }}>
            <button
              style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13, padding: 0 }}
              onClick={() => { setServerDown(false); setError(null); }}
            >Retry</button>
          </div>
        </div>
      )}

      <ErrorMsg msg={error} />

      <form onSubmit={handleSubmit} noValidate>
        <FieldInput
          label="Email or username" id="identifier" type="text"
          value={identifier} onChange={setIdentifier}
          placeholder="you@example.com" autoComplete="username"
        />
        <FieldInput
          label="Password" id="password" type="password"
          value={password} onChange={setPassword}
          placeholder="••••••••" autoComplete="current-password"
        />
        <div style={{ textAlign: 'right', marginTop: -8, marginBottom: 16 }}>
          <Link to="/forgot-password" style={s.link}>Forgot password?</Link>
        </div>
        <PrimaryButton loading={loading} disabled={serverDown && !error}>Sign in</PrimaryButton>
      </form>

      <div style={s.footer}>
        Don't have an account?{' '}
        <Link to={`/sign-up${window.location.search}`} style={s.link}>Create one</Link>
      </div>
      <div style={{ ...s.footer, marginTop: 8 }}>
        <Link to="/mfa/enroll" style={s.link}>Set up 2-step verification</Link>
      </div>
    </AuthCard>
  );
}
