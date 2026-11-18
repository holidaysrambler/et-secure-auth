/**
 * SecureAuth — Invite-only Sign-Up Page
 *
 * Public self-registration is disabled. A valid one-time invite token must be
 * present in the URL (/?invite=<token> as /app/sign-up?invite=<token>). The
 * token carries the role to assign; the server re-validates and consumes it
 * atomically when the account is created.
 */
import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';
import { apiUrl } from '../lib/connection.js';

type InviteState =
  | { kind: 'checking' }
  | { kind: 'missing' }
  | { kind: 'invalid' }
  | { kind: 'valid'; role: string; emailHint: string | null };

export function SignUpPage() {
  const navigate = useNavigate();
  const params = new URLSearchParams(window.location.search);
  const inviteToken = params.get('invite') ?? '';

  const [invite, setInvite] = useState<InviteState>({ kind: 'checking' });
  const [name, setName]           = useState('');
  const [email, setEmail]         = useState('');
  const [password, setPassword]   = useState('');
  const [confirm, setConfirm]     = useState('');
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [success, setSuccess]     = useState<string | null>(null);

  useEffect(() => {
    if (!inviteToken) { setInvite({ kind: 'missing' }); return; }
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(apiUrl('/api/experience/invites/validate'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: inviteToken }),
          signal: AbortSignal.timeout(8000),
        });
        const data = await res.json() as { valid?: boolean; role?: string; emailHint?: string | null };
        if (cancelled) return;
        if (res.ok && data.valid) {
          setInvite({ kind: 'valid', role: data.role ?? 'user', emailHint: data.emailHint ?? null });
          if (data.emailHint) setEmail(data.emailHint);
        } else {
          setInvite({ kind: 'invalid' });
        }
      } catch {
        if (!cancelled) setInvite({ kind: 'invalid' });
      }
    })();
    return () => { cancelled = true; };
  }, [inviteToken]);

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
        body: JSON.stringify({
          primaryEmail: email, password, name: name || undefined, inviteToken,
        }),
      });
      const data = await res.json() as {
        id?: string; role?: string; error?: string; issues?: Array<{ message: string }>;
      };

      if (!res.ok) {
        const msg = data.error === 'invite_required' || data.error === 'invalid_or_expired_invite'
          ? 'This invite link is invalid, expired, or has already been used.'
          : data.error === 'identifier_already_exists'
          ? 'An account with this email already exists.'
          : data.error === 'password_policy_violation'
          ? (data.issues?.[0]?.message ?? 'Password does not meet requirements.')
          : data.error ?? 'Registration failed.';
        setError(msg);
        return;
      }

      setSuccess('Account created! Redirecting to sign in…');
      setTimeout(() => navigate('/sign-in'), 1500);
    } catch {
      setError('Network error. Check your connection and try again.');
    } finally {
      setLoading(false);
    }
  };

  if (invite.kind === 'checking') {
    return (
      <AuthCard>
        <h1 style={s.title}>Create account</h1>
        <p style={s.subtitle}>Checking your invite…</p>
      </AuthCard>
    );
  }

  if (invite.kind === 'missing' || invite.kind === 'invalid') {
    return (
      <AuthCard>
        <h1 style={s.title}>Invite required</h1>
        <p style={s.subtitle}>
          {invite.kind === 'missing'
            ? 'An invite link is required to sign up.'
            : 'This invite link is invalid, expired, or has already been used.'}
        </p>
        <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 16 }}>
          Ask an administrator to generate an invite for you, then open the full link they share.
        </p>
        <Link to="/sign-in" style={{ ...s.link, display: 'inline-block' }}>Back to sign in</Link>
      </AuthCard>
    );
  }

  return (
    <AuthCard>
      <h1 style={s.title}>Create account</h1>
      <p style={s.subtitle}>Invited as <strong>{invite.role}</strong></p>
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
        <Link to="/sign-in" style={s.link}>Sign in</Link>
      </div>
    </AuthCard>
  );
}
