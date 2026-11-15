/**
 * SecureAuth — Admin Console: Device Approvals
 *
 * Lists devices that are blocked pending admin / superadmin approval and
 * lets the superadmin approve / deny them via multiple methods:
 *   - push     → fastest: push notification number-matching challenge (2 min TTL)
 *   - totp     → admin authenticator app TOTP code
 *   - email_otp→ one-time code delivered to the admin email
 */
import { getAdminToken } from '../lib/secureStore.js';
import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';

interface DeviceApproval {
  challengeId: string;
  userId: string;
  deviceId: string;
  action: string;
  status: 'pending' | 'approved' | 'denied';
  method: string | null;
  number: number | null;
  expiresAt: string;
  createdAt: string;
}

const API = '/api/sessions';
const hdr = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}` });

export function DeviceApprovalsPage() {
  const navigate = useNavigate();
  const [approvals, setApprovals] = useState<DeviceApproval[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [codeFor, setCodeFor] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [emailOtp, setEmailOtp] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await fetch(`${API}/device-approval/pending`, { headers: hdr() });
      const data = await res.json() as { approvals?: DeviceApproval[]; total?: number; error?: string };
      if (!res.ok) { setError(data.error ?? 'Failed to load approvals.'); setLoading(false); return; }
      setApprovals(data.approvals ?? []);
      setError(null);
    } catch { setError('Failed to load approvals.'); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { void load(); }, [load]);

  // Real-time push: subscribe to the core WebSocket channel (/ws) so new and
  // resolved challenges render instantly instead of waiting for a poll cycle.
  useEffect(() => {
    const token = getAdminToken() ?? '';
    if (!token) return;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws: WebSocket | null = null;
    let closed = false;
    let retry: number | undefined;

    const connect = () => {
      ws = new WebSocket(`${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}`);
      ws.onmessage = (ev) => {
        try {
          const frame = JSON.parse(String(ev.data)) as { type?: string };
          if (
            frame.type === 'device_approval_new' ||
            frame.type === 'device_approval_resolved' ||
            frame.type === 'push_challenge_new'
          ) {
            void load();
          }
        } catch { /* ignore malformed frame */ }
      };
      ws.onclose = () => {
        if (!closed) retry = window.setTimeout(connect, 3000);
      };
    };
    connect();

    return () => {
      closed = true;
      if (retry) window.clearTimeout(retry);
      if (ws) { ws.onclose = null; ws.close(); }
    };
  }, [load]);

  async function approve(a: DeviceApproval) {
    setBusyId(a.challengeId);
    const method = a.method ?? 'push';
    const body: { method: string; totpCode?: string; emailOtp?: string } = { method };
    if (method === 'totp') body.totpCode = totpCode;
    if (method === 'email_otp') body.emailOtp = emailOtp;

    const res = await fetch(`${API}/device-approval/${a.challengeId}/approve`, {
      method: 'POST', headers: { ...hdr(), 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({})) as { error?: string; success?: boolean };
    setBusyId(null);
    if (res.ok && data.success) {
      setCodeFor(null); setTotpCode(''); setEmailOtp('');
      await load();
    } else {
      setError(data.error ?? 'Approval failed.');
    }
  }

  async function deny(a: DeviceApproval) {
    setBusyId(a.challengeId);
    const res = await fetch(`${API}/device-approval/${a.challengeId}/deny`, {
      method: 'POST', headers: { ...hdr(), 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await res.json().catch(() => ({})) as { error?: string; success?: boolean };
    setBusyId(null);
    if (res.ok && data.success) { await load(); } else { setError(data.error ?? 'Deny failed.'); }
  }

  if (loading) return <div style={{ padding: 40, color: 'var(--muted)' }}>Loading…</div>;

  const methodLabel = (m: string | null) => (m === 'totp' ? 'Authenticator app (TOTP)' : m === 'email_otp' ? 'Email OTP' : m === 'push' ? 'Push notification (fastest)' : '—');

  return (
    <div style={{ padding: 32, fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <div>
          <h1 style={{ fontSize: 24, fontWeight: 700, margin: 0 }}>Device Approvals</h1>
          <p style={{ fontSize: 13, color: 'var(--muted)', marginTop: 4 }}>
            Blocked devices waiting for admin / superadmin approval
          </p>
        </div>
        <button onClick={() => navigate('/sessions')} style={ghostBtn}>← Back to sessions</button>
      </div>

      {error && <div role="alert" style={{ padding: 12, borderRadius: 8, background: 'var(--error-bg)', border: '1px solid var(--error)', color: 'var(--error)', fontSize: 13, marginBottom: 16 }}>{error}</div>}

      {loading ? null : approvals.length === 0 ? (
        <div style={{ padding: 40, textAlign: 'center', color: 'var(--muted)', background: 'var(--surface)', borderRadius: 'var(--radius)', border: '1px solid var(--border)' }}>
          No pending device approvals 🎉
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {approvals.map(a => (
            <div key={a.challengeId} style={{ background: 'var(--surface)', borderRadius: 'var(--radius)', border: '1px solid var(--border)', padding: 20, boxShadow: 'var(--shadow)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
                <div>
                  <div style={{ fontSize: 14, fontWeight: 600 }}>{a.userId}</div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2, fontFamily: 'var(--font-mono)' }}>{a.deviceId}</div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>Action: {a.action}</div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <span style={{ display: 'inline-block', padding: '3px 10px', borderRadius: 999, fontSize: 11, fontWeight: 700, background: 'var(--warning-bg)', color: 'var(--warning)' }}>PENDING</span>
                  <div style={{ fontSize: 11, color: 'var(--muted-2)', marginTop: 6 }}>Method: {methodLabel(a.method)}</div>
                  <div style={{ fontSize: 11, color: 'var(--muted-2)', marginTop: 2 }}>Ref #{String(a.number ?? '').padStart(2, '0')} · expires {new Date(a.expiresAt).toLocaleTimeString()}</div>
                </div>
              </div>

              {busyId === a.challengeId ? (
                <div style={{ marginTop: 14, fontSize: 13, color: 'var(--muted)' }}>Processing…</div>
              ) : (
                <div style={{ display: 'flex', gap: 10, marginTop: 14, flexWrap: 'wrap' }}>
                  <button onClick={() => approve(a)} style={primaryBtn}>Approve</button>
                  <button onClick={() => deny(a)} style={dangerBtn}>Deny</button>
                  <button onClick={() => { setCodeFor(codeFor === a.challengeId ? null : a.challengeId); setTotpCode(''); setEmailOtp(''); }} style={ghostBtn}>Method options</button>
                </div>
              )}

              {codeFor === a.challengeId && (
                <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                    Fastest path: the admin device approves via push notification. Alternative: TOTP or email OTP.
                  </div>
                  {a.method === 'totp' && (
                    <input value={totpCode} onChange={e => setTotpCode(e.target.value)} placeholder="TOTP code" style={inputStyle} />
                  )}
                  {a.method === 'email_otp' && (
                    <input value={emailOtp} onChange={e => setEmailOtp(e.target.value)} placeholder="Email OTP code" style={inputStyle} />
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const ghostBtn: React.CSSProperties = {
  padding: '8px 14px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)',
  background: 'var(--surface)', color: 'var(--text)', fontSize: 12, fontWeight: 600, cursor: 'pointer',
};
const primaryBtn: React.CSSProperties = {
  padding: '8px 14px', borderRadius: 'var(--radius-sm)', border: 0,
  background: 'var(--brand)', color: '#fff', fontSize: 12, fontWeight: 600, cursor: 'pointer',
};
const dangerBtn: React.CSSProperties = {
  padding: '8px 14px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--error)',
  background: 'var(--surface)', color: 'var(--error)', fontSize: 12, fontWeight: 600, cursor: 'pointer',
};
const inputStyle: React.CSSProperties = {
  padding: '10px 12px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border)',
  background: 'var(--surface)', fontSize: 14, color: 'var(--text)', outline: 'none', fontFamily: 'var(--font-mono)',
};
