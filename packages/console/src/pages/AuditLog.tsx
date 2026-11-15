import { getAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';

interface Log {
  id: string; key: string; result: string;
  created_at: string; user_id: string | null; ip: string | null;
  payload?: Record<string, unknown>;
}

const API = '/api';
const headers = () => ({
  Authorization: `Bearer ${getAdminToken() ?? ''}`,
  'Content-Type': 'application/json',
});

// All known event keys grouped by category for the filter dropdown
const EVENT_GROUPS: Record<string, string[]> = {
  'Sign-in': [
    'Interaction.SignIn.Submit', 'Interaction.SignIn.PasswordVerified',
    'Interaction.SignIn.Failed', 'Interaction.Register.Submit',
  ],
  'MFA — TOTP': ['User.MfaFactor.Totp.Enroll', 'User.MfaFactor.Totp.Verify', 'User.MfaFactor.Totp.Delete'],
  'MFA — WebAuthn/USB': [
    'User.MfaFactor.WebAuthn.Register', 'User.MfaFactor.WebAuthn.Authenticate',
    'User.MfaFactor.UsbToken.Enroll', 'User.MfaFactor.UsbToken.Verify',
  ],
  'MFA — Biometric': [
    'User.MfaFactor.Biometric.Enroll', 'User.MfaFactor.Biometric.Verify',
  ],
  'MFA — OTP': [
    'User.MfaFactor.EmailOtp.Send', 'User.MfaFactor.EmailOtp.Verify',
    'User.MfaFactor.SmsOtp.Send', 'User.MfaFactor.SmsOtp.Verify',
  ],
  'MFA — Backup': ['User.MfaFactor.BackupCode.Generate', 'User.MfaFactor.BackupCode.Verify'],
  'Offline Admin': [
    'OfflineSession.Issued', 'OfflineSession.Synced', 'OfflineSession.Revoked',
    'DeviceAttestation.Verified', 'DeviceAttestation.Failed',
  ],
  'Admin': ['AdminAuth.Login', 'AdminAuth.Logout', 'AdminAuth.OtpSent', 'AdminAuth.OtpVerified'],
};

// Icon per event key prefix
function eventIcon(key: string): string {
  if (key.includes('Biometric'))   return '👆';
  if (key.includes('WebAuthn') || key.includes('UsbToken')) return '🔑';
  if (key.includes('Totp'))        return '🔐';
  if (key.includes('Otp'))         return '📧';
  if (key.includes('BackupCode'))  return '🗝';
  if (key.includes('Offline'))     return '📴';
  if (key.includes('Admin'))       return '🛡';
  if (key.includes('SignIn'))      return '🔓';
  if (key.includes('Register'))    return '✅';
  return '📋';
}

export function AuditLogPage() {
  const [logs, setLogs]         = useState<Log[]>([]);
  const [total, setTotal]       = useState(0);
  const [page, setPage]         = useState(1);
  const [filterKey, setFilterKey]       = useState('');
  const [filterResult, setFilterResult] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [loading, setLoading]   = useState(true);

  const load = async () => {
    setLoading(true);
    const qs = new URLSearchParams({
      page: String(page), pageSize: '30',
      ...(filterKey    && { key: filterKey }),
      ...(filterResult && { result: filterResult }),
    });
    const res = await fetch(`${API}/logs?${qs}`, { headers: headers() });
    const d = await res.json() as { logs: Log[]; total: number };
    setLogs(d.logs ?? []); setTotal(d.total ?? 0); setLoading(false);
  };

  useEffect(() => { void load(); }, [page, filterKey, filterResult]);

  return (
    <div style={{ padding: 32 }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 8 }}>Audit Logs</h1>
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 24 }}>
        All authentication, MFA, biometric, USB, offline admin, and OTP events
      </p>

      {/* Filters */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap' }}>
        <select
          value={filterKey}
          onChange={(e) => { setFilterKey(e.target.value); setPage(1); }}
          style={{ ...inp, flex: 'none', width: 260 }}
        >
          <option value="">All event types</option>
          {Object.entries(EVENT_GROUPS).map(([group, keys]) => (
            <optgroup key={group} label={group}>
              {keys.map(k => <option key={k} value={k}>{k}</option>)}
            </optgroup>
          ))}
        </select>
        <input
          value={filterKey}
          onChange={(e) => { setFilterKey(e.target.value); setPage(1); }}
          placeholder="Or type event key…"
          style={inp}
        />
        <select
          value={filterResult}
          onChange={(e) => { setFilterResult(e.target.value); setPage(1); }}
          style={{ ...inp, flex: 'none', width: 140 }}
        >
          <option value="">All results</option>
          <option value="Success">✅ Success</option>
          <option value="Error">❌ Error</option>
        </select>
        <button onClick={() => { setFilterKey(''); setFilterResult(''); setPage(1); }} style={{ ...pgBtn, padding: '8px 14px' }}>
          Clear
        </button>
      </div>

      {/* Stats bar */}
      <div style={{ display: 'flex', gap: 16, marginBottom: 20 }}>
        {[
          { label: 'Total events', value: total },
          { label: 'This page', value: logs.length },
          { label: 'Errors', value: logs.filter(l => l.result === 'Error').length },
          { label: 'Biometric', value: logs.filter(l => l.key.includes('Biometric')).length },
          { label: 'USB', value: logs.filter(l => l.key.includes('UsbToken')).length },
          { label: 'OTP', value: logs.filter(l => l.key.includes('Otp')).length },
          { label: 'Offline', value: logs.filter(l => l.key.includes('Offline')).length },
        ].map(s => (
          <div key={s.label} style={{ background: '#fff', borderRadius: 10, padding: '10px 16px', boxShadow: '0 1px 6px rgba(0,0,0,.06)', minWidth: 90 }}>
            <div style={{ fontSize: 20, fontWeight: 700 }}>{s.value}</div>
            <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 2 }}>{s.label}</div>
          </div>
        ))}
      </div>

      {loading ? <p style={{ color: 'var(--muted)' }}>Loading…</p> : (
        <>
          <div style={{ background: '#fff', borderRadius: 12, boxShadow: '0 2px 12px rgba(0,0,0,.06)', overflow: 'hidden' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
              <thead>
                <tr style={{ background: 'var(--bg)', borderBottom: '1px solid var(--border-2)' }}>
                  {['', 'Timestamp', 'Event', 'Method', 'Result', 'User', 'IP'].map(h => (
                    <th key={h} style={{ padding: '10px 14px', textAlign: 'left', fontWeight: 600, color: 'var(--muted)', whiteSpace: 'nowrap' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {logs.map(l => {
                  const method = detectMethod(l.key);
                  return (
                    <React.Fragment key={l.id}>
                      <tr
                        style={{ borderBottom: '1px solid var(--surface-2)', cursor: 'pointer', background: expanded === l.id ? 'var(--surface-2)' : undefined }}
                        onClick={() => setExpanded(expanded === l.id ? null : l.id)}
                      >
                        <td style={{ padding: '10px 14px', fontSize: 16 }}>{eventIcon(l.key)}</td>
                        <td style={{ padding: '10px 14px', color: 'var(--muted)', whiteSpace: 'nowrap' }}>
                          {new Date(l.created_at).toLocaleString()}
                        </td>
                        <td style={{ padding: '10px 14px', fontFamily: 'monospace', fontWeight: 500, maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {l.key}
                        </td>
                        <td style={{ padding: '10px 14px' }}>
                          {method && (
                            <span style={{ padding: '2px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600, background: methodColor(method).bg, color: methodColor(method).text }}>
                              {method}
                            </span>
                          )}
                        </td>
                        <td style={{ padding: '10px 14px' }}>
                          <span style={{ padding: '2px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600, background: l.result === 'Success' ? 'var(--success-bg)' : 'var(--error-bg)', color: l.result === 'Success' ? 'var(--success)' : 'var(--error)' }}>
                            {l.result}
                          </span>
                        </td>
                        <td style={{ padding: '10px 14px', color: 'var(--muted)', fontFamily: 'monospace', fontSize: 11 }}>
                          {l.user_id ? l.user_id.slice(0, 10) + '…' : '—'}
                        </td>
                        <td style={{ padding: '10px 14px', color: 'var(--muted)' }}>{l.ip ?? '—'}</td>
                      </tr>
                      {expanded === l.id && l.payload && (
                        <tr style={{ background: 'var(--surface-2)' }}>
                          <td colSpan={7} style={{ padding: '0 14px 14px 42px' }}>
                            <pre style={{ margin: 0, fontSize: 11, color: 'var(--text-2)', background: 'var(--surface-2)', borderRadius: 8, padding: '10px 14px', overflow: 'auto', maxHeight: 200 }}>
                              {JSON.stringify(l.payload, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
                {!logs.length && (
                  <tr><td colSpan={7} style={{ padding: 40, textAlign: 'center', color: 'var(--muted)' }}>No logs found</td></tr>
                )}
              </tbody>
            </table>
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 16, fontSize: 13, color: 'var(--muted)' }}>
            <span>{total} total events · page {page}</span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1} style={pgBtn}>← Prev</button>
              <button onClick={() => setPage(p => p + 1)} disabled={logs.length < 30} style={pgBtn}>Next →</button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function detectMethod(key: string): string {
  if (key.includes('Biometric'))          return 'Biometric';
  if (key.includes('WebAuthn'))           return 'WebAuthn';
  if (key.includes('UsbToken'))           return 'USB Token';
  if (key.includes('Totp'))               return 'TOTP';
  if (key.includes('EmailOtp'))           return 'Email OTP';
  if (key.includes('SmsOtp'))             return 'SMS OTP';
  if (key.includes('BackupCode'))         return 'Backup Code';
  if (key.includes('Offline'))            return 'Offline';
  if (key.includes('Password'))           return 'Password';
  return '';
}

function methodColor(method: string): { bg: string; text: string } {
  const map: Record<string, { bg: string; text: string }> = {
    'Biometric':  { bg: 'var(--info-bg)', text: 'var(--info)' },
    'WebAuthn':   { bg: 'var(--error-bg)', text: 'var(--error)' },
    'USB Token':  { bg: 'var(--warning-bg)', text: 'var(--warning)' },
    'TOTP':       { bg: 'var(--success-bg)', text: 'var(--success)' },
    'Email OTP':  { bg: 'var(--brand-light)', text: 'var(--brand)' },
    'SMS OTP':    { bg: 'var(--error-bg)', text: 'var(--error)' },
    'Backup Code':{ bg: 'var(--bg)', text: 'var(--muted)' },
    'Offline':    { bg: 'var(--surface)', text: 'var(--surface)' },
    'Password':   { bg: 'var(--info-bg)', text: 'var(--info)' },
  };
  return map[method] ?? { bg: 'var(--bg)', text: 'var(--muted)' };
}

const inp: React.CSSProperties   = { flex: 1, padding: '10px 14px', border: '1.5px solid var(--border)', borderRadius: 8, fontSize: 14 };
const pgBtn: React.CSSProperties = { padding: '4px 10px', borderRadius: 6, border: '1px solid var(--border)', background: '#fff', cursor: 'pointer', fontSize: 12 };
