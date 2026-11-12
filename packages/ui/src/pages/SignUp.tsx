import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';

export function SignUpPage() {
  const navigate = useNavigate();
  const [name, setName]           = useState('');
  const [email, setEmail]         = useState('');
  const [password, setPassword]   = useState('');
  const [confirm, setConfirm]     = useState('');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [success, setSuccess]     = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email || !password || !confirm) { setError('All fields are required.'); return; }
    if (password !== confirm) { setError('Passwords do not match.'); return; }
    setError(null); setLoading(true);

    try {
      const res = await fetch('/api/experience/sign-in/sign-up', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ primaryEmail: email, password, name }),
      });
      const data = await res.json() as { error?: string; reason?: string; id?: string };

      if (!res.ok) {
        setError(
          data.error === 'identifier_already_exists' ? 'An account with that email already exists.' :
          data.error === 'password_policy_violation'  ? (data.reason ?? 'Password does not meet requirements.') :
          data.error ?? 'Registration failed.',
        );
        return;
      }
      setSuccess('Account created! Redirecting to sign in…');
      setTimeout(() => navigate('/sign-in'), 1500);
    } catch {
      setError('Network error. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>Create account</h1>
      <p style={s.subtitle}>Get started with SecureAuth</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />
      <form onSubmit={handleSubmit} noValidate>
        <FieldInput label="Full name"  id="name"  type="text"  value={name}
          onChange={setName} placeholder="Jane Smith" autoComplete="name" />
        <FieldInput label="Email address" id="email" type="email" value={email}
          onChange={setEmail} placeholder="you@example.com" autoComplete="email" />
        <FieldInput label="Password"  id="password" type="password" value={password}
          onChange={setPassword} placeholder="Min. 8 chars" autoComplete="new-password" />
        <FieldInput label="Confirm password" id="confirm" type="password" value={confirm}
          onChange={setConfirm} placeholder="Repeat password" autoComplete="new-password" />
        <PrimaryButton loading={loading}>Create account</PrimaryButton>
      </form>
      <div style={s.footer}>
        Already have an account? <Link to="/sign-in" style={s.link}>Sign in</Link>
      </div>
    </AuthCard>
  );
}
