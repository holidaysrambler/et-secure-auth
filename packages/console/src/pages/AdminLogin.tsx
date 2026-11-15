/**
 * SecureAuth Admin Console — Login Page
 *
 * Handles:
 *   - Online: email + password → session token (OTP for new device)
 *   - Offline: email + password → short-lived offline JWT (Electron only)
 * Pre-fills kptjms991@gmail.com as the default admin email.
 */
import React, { useMemo, useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';

const API = '/api';

function getDeviceId(): string {
  const existing = localStorage.getItem('sa_device_id');
  if (existing) return existing;
  const value = crypto.randomUUID();
  localStorage.setItem('sa_device_id', value);
  return value;
}

// Detect Electron
const isElectron = typeof window !== 'undefined' &&
  !!(window as unknown as { electronAPI?: unknown }).electronAPI;

export function AdminLoginPage() {
  const navigate = useNavigate();
  const deviceId = useMemo(getDeviceId, []);

  const [email, setEmail]       = useState('kptjms991@gmail.com');
  const [password, setPassword] = useState('');
  const [otp, setOtp]           = useState('');
  const [label, setLabel]       = useState(() =>
    navigator.userAgent.includes('Windows') ? 'Windows workstation'
    : navigator.userAgent.includes('Mac')    ? 'Mac workstation'
    : 'Admin device'
  );
  const [needsOtp, setNeedsOtp] = useState(false);
  const [devOtp, setDevOtp]     = useState('');
  const [error, setError]       = useState('');
  const [info, setInfo]         = useState('');
  const [busy, setBusy]         = useState(false);
  const [isOffline, setIsOffline] = useState(false);

  // Check online status
  useEffect(() => {
    const check = async () => {
      try {
        const res = await fetch(`${API.replace('/api', '')}/health`, { signal: AbortSignal.timeout(3000) });
        setIsOffline(!res.ok);
      } catch {
        setIsOffline(true);
      }
    };
    void check();
    window.addEventListener('online', () => setIsOffline(false));
    window.addEventListener('offline', () => setIsOffline(true));
  }, []);

  async function submitOnline(e: React.FormEvent) {
    e.preventDefault();
    setError(''); setInfo(''); setBusy(true);
    try {
      const endpoint = needsOtp ? 'verify-otp' : 'login';
      const body = needsOtp
        ? { email, password, deviceId, otp, label }
        : { email, password, deviceId };

      const res = await fetch(`${API}/admin/auth/${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json() as {
        status?: string; token?: string; devOtp?: string;
        error?: string; email?: string; name?: string;
      };

      if (!res.ok) {
        throw new Error(
          data.error === 'invalid_admin_credentials'
            ? 'Invalid email or password.'
            : data.error === 'invalid_or_expired_otp'
            ? 'Invalid or expired code. Try again.'
            : data.error ?? 'Authentication failed.'
        );
      }

      if (data.status === 'otp_required') {
        setNeedsOtp(true);
        setDevOtp(data.devOtp ?? '');
        setInfo('A verification code was sent to your admin email.');
        return;
      }

      if (data.token) {
        localStorage.setItem('sa_admin_token', data.token);
        if (data.email) localStorage.setItem('sa_admin_email', data.email);
        if (data.name)  localStorage.setItem('sa_admin_name', data.name);
        navigate('/dashboard', { replace: true });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  async function submitOffline(e: React.FormEvent) {
    e.preventDefault();
    setError(''); setInfo(''); setBusy(true);
    try {
      // In Electron: use the ipcRenderer offline auth
      if (isElectron) {
        const eAPI = (window as unknown as {
          electronAPI: { offlineAuth: (p: { deviceId: string; method: string }) => Promise<{ offlineToken?: string; error?: string }> }
        }).electronAPI;
        const result = await eAPI.offlineAuth({ deviceId, method: 'password' });
        if (result.error) throw new Error(result.error);
        // Store offline token
        localStorage.setItem('sa_admin_token', result.offlineToken ?? '');
        localStorage.setItem('sa_offline_mode', 'true');
        navigate('/dashboard', { replace: true });
        return;
      }

      // Web fallback: try offline endpoint directly
      const res = await fetch(`${API}/admin/auth/offline`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, deviceId, authMethod: 'password' }),
      });
      const data = await res.json() as { token?: string; error?: string };
      if (!res.ok || !data.token) throw new Error(data.error ?? 'Offline auth failed.');
      localStorage.setItem('sa_admin_token', data.token);
      localStorage.setItem('sa_offline_mode', 'true');
      navigate('/dashboard', { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Offline authentication failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={shell}>
      <div style={card}>
        <div style={mark}>SA</div>
        <h1 style={{ margin: '18px 0 4px', fontSize: 24, fontWeight: 700 }}>Admin access</h1>
        <p style={{ color: 'var(--muted)', marginTop: 0, fontSize: 13 }}>
          {needsOtp
            ? 'Verify this device with the code sent to your email.'
            : isOffline
            ? '⚠ Server unreachable — offline mode available.'
            : 'Sign in to the SecureAuth control plane.'}
        </p>

        {isOffline && (
          <div style={warnBox}>
            🔴 Server offline. Use offline authentication to access cached data.
          </div>
        )}

        {error && <div role="alert" style={errorBox}>{error}</div>}
        {info  && <div role="status" style={infoBox}>{info}</div>}
        {devOtp && (
          <div style={devBox}>
            Dev OTP: <strong style={{ letterSpacing: 2 }}>{devOtp}</strong>
            <div style={{ fontSize: 11, marginTop: 4 }}>Not shown in production.</div>
          </div>
        )}

        <form onSubmit={isOffline ? submitOffline : submitOnline}>
          <div style={fieldWrap}>
            <label style={lbl}>Admin email</label>
            <input
              autoFocus={!needsOtp} style={inp} type="email"
              value={email} onChange={e => setEmail(e.target.value)}
              autoComplete="username" required
              disabled={needsOtp}
            />
          </div>
          <div style={fieldWrap}>
            <label style={lbl}>Password</label>
            <input
              style={inp} type="password"
              value={password} onChange={e => setPassword(e.target.value)}
              autoComplete="current-password" required
            />
          </div>
          {needsOtp && (
            <>
              <div style={fieldWrap}>
                <label style={lbl}>Verification code</label>
                <input
                  autoFocus style={{ ...inp, letterSpacing: 4, fontFamily: 'monospace' }}
                  inputMode="numeric" maxLength={6}
                  value={otp} onChange={e => setOtp(e.target.value.replace(/\D/g, ''))}
                  autoComplete="one-time-code" required
                />
              </div>
              <div style={fieldWrap}>
                <label style={lbl}>Device label</label>
                <input style={inp} value={label} onChange={e => setLabel(e.target.value)} />
              </div>
            </>
          )}
          <button disabled={busy} style={btn}>
            {busy ? 'Checking…'
              : needsOtp ? 'Verify device'
              : isOffline ? 'Sign in (offline)'
              : 'Sign in'}
          </button>
          {isOffline && !needsOtp && (
            <button
              type="button" disabled={busy}
              style={{ ...btn, marginTop: 8, background: 'var(--surface)' }}
              onClick={() => { setIsOffline(false); setError(''); }}
            >
              Retry online connection
            </button>
          )}
        </form>

        <div style={{ marginTop: 20, fontSize: 12, color: 'var(--muted)' }}>
          Sessions expire after 60 minutes. New devices require email OTP verification.
        </div>
      </div>
    </div>
  );
}

const shell: React.CSSProperties = {
  minHeight: '100vh', display: 'grid', placeItems: 'center',
  background: 'var(--bg)', fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
};
const card: React.CSSProperties = {
  width: 400, maxWidth: 'calc(100vw - 32px)',
  background: 'var(--liquid-bg)',
  border: '1px solid var(--liquid-border)',
  borderRadius: 18,
  boxShadow: 'var(--liquid-shadow)',
  backdropFilter: 'var(--liquid-blur)',
  ...({ WebkitBackdropFilter: 'var(--liquid-blur)' } as React.CSSProperties),
  padding: 36,
};
const mark: React.CSSProperties = {
  width: 48, height: 48, borderRadius: 9999, display: 'grid',
  placeItems: 'center', background: 'var(--neu-bg)', color: 'var(--brand)',
  fontWeight: 800, fontSize: 16,
  boxShadow: '7px 7px 16px var(--neu-shadow-dark), -7px -7px 16px var(--neu-shadow-light)',
};
const fieldWrap: React.CSSProperties = { marginTop: 16 };
const lbl: React.CSSProperties = { display: 'block', fontSize: 13, fontWeight: 600, color: 'var(--text-2)', marginBottom: 7 };
const inp: React.CSSProperties = {
  display: 'block', width: '100%', boxSizing: 'border-box',
  padding: '11px 12px', border: 'none', borderRadius: 14,
  background: 'var(--neu-bg)', fontSize: 14, color: 'var(--text)', outline: 'none',
  boxShadow: '4px 4px 10px var(--neu-shadow-dark), -4px -4px 10px var(--neu-shadow-light)',
};
const btn: React.CSSProperties = {
  width: '100%', marginTop: 22, padding: 12,
  border: 0, borderRadius: 16, background: 'var(--neu-bg)', color: 'var(--brand)',
  fontWeight: 700, fontSize: 15, cursor: 'pointer',
  boxShadow: '7px 7px 16px var(--neu-shadow-dark), -7px -7px 16px var(--neu-shadow-light)',
};
const errorBox: React.CSSProperties = { padding: 10, borderRadius: 8, background: 'var(--error-bg)', color: '#b3261e', fontSize: 13, marginBottom: 12 };
const infoBox: React.CSSProperties  = { padding: 10, borderRadius: 8, background: 'var(--brand-light)', color: 'var(--brand-dark)', fontSize: 13, marginBottom: 12 };
const devBox: React.CSSProperties   = { padding: 10, borderRadius: 8, background: 'var(--warning-bg)', color: 'var(--warning)', fontSize: 13, marginBottom: 12 };
const warnBox: React.CSSProperties  = { padding: 10, borderRadius: 8, background: 'var(--warning-bg)', color: 'var(--warning)', fontSize: 13, marginBottom: 12, border: '1px solid var(--border)' };
