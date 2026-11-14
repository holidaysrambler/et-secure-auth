/**
 * SecureAuth — Sign-Up Page
 */
import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';
import { apiUrl } from '../lib/connection.js';

export function SignUpPage() {
  const navigate = useNavigate();
  const [name, setName]           = useState('');
  const [email, setEmail]         = useState('');
  const [password, setPassword]   = useState('');
  const [confirm, setConfirm]     = useState('');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [success, setSuccess]     = useState<string | null>(null);

  const params = new URLSearchParams(window.location.search);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email || !password) { setError('Email and password are required.'); return; }
    if (password !== confirm) { setError('Passwords do not match.'); return; }
    if (password.length < 8)  { setError('Password must be at least 8 characters.'); return; }
    setError(null); setLoading(true);

    try {
      const res = await fetch(apiUrl('/api/experience/sign-in/sign-up'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ primaryEmail: email, password, name: name || undefined }),
      });
      const data = await res.json() as { id?: string; error?: string; issues?: Array<{ message: string }> };

      if (!res.ok) {
        const msg = data.error === 'identifier_already_exists'
          ? 'An account with this email already exists.'
          : data.error === 'password_policy_violation'
          ? (data.issues?.[0]?.message ?? 'Password does not meet requirements.')
          : data.error ?? 'Registration failed.';
        setError(msg);
        return;
      }

      setSuccess('Account created! Redirecting to sign in…');
      setTimeout(() => navigate(`/sign-in${window.location.search}`), 1500);
    } catch {
      setError('Network error. Check your connection and try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>Create account</h1>
      <p style={s.subtitle}>Sign up for SecureAuth</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      <form onSubmit={handleSubmit} noValidate>
        <FieldInput
          label="Full name (optional)" id="name" type="text"
          value={name} onChange={setName}
          placeholder="Your name" autoComplete="name"
        />
        <FieldInput
          label="Email address" id="email" type="email"
          value={email} onChange={setEmail}
          placeholder="you@example.com" autoComplete="email"
        />
        <FieldInput
          label="Password" id="password" type="password"
          value={password} onChange={setPassword}
          placeholder="Min. 8 characters" autoComplete="new-password"
        />
        <FieldInput
          label="Confirm password" id="confirm" type="password"
          value={confirm} onChange={setConfirm}
          placeholder="Repeat password" autoComplete="new-password"
        />
        <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 8, marginTop: -4 }}>
          Use at least 8 characters with uppercase, lowercase, and a number.
        </div>
        <PrimaryButton loading={loading}>Create account</PrimaryButton>
      </form>
      <div style={s.footer}>
        Already have an account?{' '}
        <Link to={`/sign-in${window.location.search}`} style={s.link}>Sign in</Link>
      </div>
    </AuthCard>
  );
}
