import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, s } from '../components/AuthCard.js';

const API = '/api/experience/sign-in';

export function SignInPage() {
  const navigate = useNavigate();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword]     = useState('');
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState<string | null>(null);

  // Grab the OIDC interaction uid from the URL if present
  const params = new URLSearchParams(window.location.search);
  const interactionUid = params.get('interaction_uid') ?? crypto.randomUUID();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identifier || !password) { setError('Please fill in all fields.'); return; }
    setError(null); setLoading(true);
    try {
      // Init session
      await fetch(`${API}/init`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interactionUid }),
        credentials: 'include',
      });

      // Submit password
      const res = await fetch(`${API}/password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ interactionUid, identifier, password }),
        credentials: 'include',
      });
      const data = await res.json() as {
        status?: string; nextStep?: string;
        enrolledFactors?: string[]; error?: string;
      };

      if (!res.ok) {
        setError(data.error === 'invalid_credentials'
          ? 'Incorrect email or password.'
          : data.error ?? 'Sign-in failed.');
        return;
      }

      if (data.nextStep === 'mfa' || data.status === 'mfa_required') {
        navigate(`/mfa?interaction_uid=${interactionUid}&factors=${(data.enrolledFactors ?? []).join(',')}`);
      } else {
        // Complete consent
        await fetch(`${API}/consent`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ interactionUid }),
          credentials: 'include',
        });
        window.location.href = params.get('redirect_uri') ?? '/';
      }
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>Welcome back</h1>
      <p style={s.subtitle}>Sign in to your account</p>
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
        <PrimaryButton loading={loading}>Sign in</PrimaryButton>
      </form>
      <div style={s.footer}>
        Don't have an account?{' '}
        <Link to={`/sign-up${window.location.search}`} style={s.link}>Create one</Link>
      </div>
    </AuthCard>
  );
}
