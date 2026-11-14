import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';
import { apiUrl } from '../lib/connection.js';

export function ForgotPasswordPage() {
  const [step, setStep]       = useState<'request' | 'reset'>('request');
  const [email, setEmail]     = useState('');
  const [code, setCode]       = useState('');
  const [newPw, setNewPw]     = useState('');
  const [confirm, setConfirm] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const requestReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email) { setError('Email is required.'); return; }
    setError(null); setLoading(true);
    try {
      await fetch(apiUrl('/api/experience/sign-in/forgot-password'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      setSuccess('If that email exists, a reset code has been sent.');
      setStep('reset');
    } catch { setError('Network error.'); }
    finally { setLoading(false); }
  };

  const submitReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!code || !newPw || !confirm) { setError('All fields are required.'); return; }
    if (newPw !== confirm) { setError('Passwords do not match.'); return; }
    setError(null); setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/experience/sign-in/reset-password'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, code, newPassword: newPw }),
      });
      const data = await res.json() as { error?: string; reason?: string };
      if (!res.ok) {
        setError(data.error === 'invalid_or_expired_code' ? 'Invalid or expired code.' :
                 data.error === 'password_policy_violation' ? (data.reason ?? 'Password too weak.') :
                 'Reset failed.');
        return;
      }
      setSuccess('Password reset! You can now sign in.');
    } catch { setError('Network error.'); }
    finally { setLoading(false); }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>{step === 'request' ? 'Reset password' : 'Set new password'}</h1>
      <p style={s.subtitle}>
        {step === 'request'
          ? "Enter your email and we'll send you a reset code."
          : 'Enter the code from your email and choose a new password.'}
      </p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={success} />

      {step === 'request' ? (
        <form onSubmit={requestReset} noValidate>
          <FieldInput label="Email address" id="email" type="email"
            value={email} onChange={setEmail} placeholder="you@example.com" autoComplete="email" />
          <PrimaryButton loading={loading}>Send reset code</PrimaryButton>
        </form>
      ) : (
        <form onSubmit={submitReset} noValidate>
          <FieldInput label="Reset code" id="code" type="text"
            value={code} onChange={setCode} placeholder="6-digit code" autoComplete="one-time-code" />
          <FieldInput label="New password" id="newpw" type="password"
            value={newPw} onChange={setNewPw} placeholder="Min. 8 chars" autoComplete="new-password" />
          <FieldInput label="Confirm new password" id="confirm" type="password"
            value={confirm} onChange={setConfirm} placeholder="Repeat password" autoComplete="new-password" />
          <PrimaryButton loading={loading}>Reset password</PrimaryButton>
        </form>
      )}
      <div style={s.footer}>
        <Link to="/sign-in" style={s.link}>← Back to sign in</Link>
      </div>
    </AuthCard>
  );
}
