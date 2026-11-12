import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';

const API = '/api';
function getDeviceId(): string {
  const existing = localStorage.getItem('sa_device_id');
  if (existing) return existing;
  const value = crypto.randomUUID();
  localStorage.setItem('sa_device_id', value);
  return value;
}

export function AdminLoginPage() {
  const navigate = useNavigate();
  const deviceId = useMemo(getDeviceId, []);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [otp, setOtp] = useState('');
  const [label, setLabel] = useState('Admin workstation');
  const [needsOtp, setNeedsOtp] = useState(false);
  const [devOtp, setDevOtp] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setError(''); setBusy(true);
    try {
      const endpoint = needsOtp ? 'verify-otp' : 'login';
      const body = needsOtp ? { email, password, deviceId, otp, label } : { email, password, deviceId };
      const res = await fetch(`${API}/admin/auth/${endpoint}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      const data = await res.json() as { status?: string; token?: string; devOtp?: string; error?: string };
      if (!res.ok) throw new Error(data.error === 'invalid_admin_credentials' ? 'Check your admin email and password.' : data.error ?? 'Unable to authenticate');
      if (data.status === 'otp_required') { setNeedsOtp(true); setDevOtp(data.devOtp ?? ''); setError('A one-time code was sent to the configured admin contact.'); return; }
      if (data.token) { localStorage.setItem('sa_admin_token', data.token); navigate('/dashboard', { replace: true }); }
    } catch (err) { setError(err instanceof Error ? err.message : 'Unable to authenticate'); }
    finally { setBusy(false); }
  }

  return <div style={shell}>
    <div style={card}>
      <div style={mark}>SA</div>
      <h1 style={{ margin: '18px 0 6px', fontSize: 26 }}>Admin access</h1>
      <p style={{ color: '#6e6e73', marginTop: 0 }}>{needsOtp ? 'Verify this device before continuing.' : 'Sign in to the SecureAuth control plane.'}</p>
      {error && <div role="status" style={error.includes('Check') || error.includes('Unable') ? errorBox : infoBox}>{error}</div>}
      {devOtp && <div role="status" style={devBox}>Development OTP: <strong>{devOtp}</strong><div style={{ marginTop: 4, fontSize: 11 }}>This is shown only when NODE_ENV is not production.</div></div>}
      <form onSubmit={submit}>
        <label style={label}>Admin email<input autoFocus={!needsOtp} style={input} type="email" value={email} onChange={e => setEmail(e.target.value)} autoComplete="username" required /></label>
        <label style={label}>Password<input style={input} type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" required /></label>
        {needsOtp && <><label style={label}>One-time password<input autoFocus style={{ ...input, letterSpacing: 4, fontFamily: 'ui-monospace, SFMono-Regular, monospace' }} inputMode="numeric" pattern="[0-9]*" maxLength={6} value={otp} onChange={e => setOtp(e.target.value.replace(/\D/g, ''))} autoComplete="one-time-code" required /></label><label style={label}>Device label<input style={input} value={label} onChange={e => setLabel(e.target.value)} /></label></>}
        <button disabled={busy} style={button}>{busy ? 'Checking…' : needsOtp ? 'Verify device' : 'Continue'}</button>
      </form>
      <div style={{ marginTop: 18, fontSize: 12, color: '#8e8e93' }}>Admin sessions expire after 15 minutes. New devices require OTP verification.</div>
    </div>
  </div>;
}
const shell: React.CSSProperties = { minHeight: '100vh', display: 'grid', placeItems: 'center', background: '#f5f5f7', fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' };
const card: React.CSSProperties = { width: 380, maxWidth: 'calc(100vw - 32px)', background: '#fff', padding: 32, borderRadius: 16, boxShadow: '0 12px 40px rgba(0,0,0,.10)' };
const mark: React.CSSProperties = { width: 48, height: 48, borderRadius: 13, display: 'grid', placeItems: 'center', background: '#6139F5', color: '#fff', fontWeight: 800 };
const label: React.CSSProperties = { display: 'block', marginTop: 16, fontSize: 13, fontWeight: 600, color: '#3c3c43' };
const input: React.CSSProperties = { display: 'block', width: '100%', boxSizing: 'border-box', marginTop: 7, padding: '11px 12px', border: '1px solid #d2d2d7', borderRadius: 8, fontSize: 14 };
const button: React.CSSProperties = { width: '100%', marginTop: 22, padding: 12, border: 0, borderRadius: 8, background: '#6139F5', color: '#fff', fontWeight: 700, cursor: 'pointer' };
const errorBox: React.CSSProperties = { padding: 10, borderRadius: 8, background: '#fce8e6', color: '#b3261e', fontSize: 13 };
const infoBox: React.CSSProperties = { padding: 10, borderRadius: 8, background: '#eef0ff', color: '#40318f', fontSize: 13 };
const devBox: React.CSSProperties = { padding: 10, borderRadius: 8, background: '#fff3cd', color: '#7a5b00', fontSize: 13, marginBottom: 12 };
