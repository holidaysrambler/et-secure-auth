/**
 * SecureAuth Admin Console — Settings Page
 * SMTP config, MFA policy, HOTP provisioning, Ledger verification.
 */
import { getAdminToken } from '../lib/secureStore.js';
import React, { useState, useEffect } from 'react';

const API = '/api';
const hdr = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}`, 'Content-Type': 'application/json' });

type Tab = 'base-url' | 'smtp' | 'mfa' | 'hotp' | 'ledger' | 'admin-signup';

export function SettingsPage() {
  const [tab, setTab] = useState<Tab>('smtp');

  return (
    <div style={{ padding: 32, fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 4 }}>Settings</h1>
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 24 }}>Configure SMTP, MFA policy, HOTP provisioning, and verify the audit ledger</p>

      <div style={{ display: 'flex', gap: 4, background: 'var(--bg)', borderRadius: 8, padding: 3, marginBottom: 24, width: 'fit-content', flexWrap: 'wrap' }}>
        {([
          ['base-url', '🌐 Base URL'], ['smtp', '📧 SMTP'], ['mfa', '🔐 MFA Policy'],
          ['hotp', '🔑 HOTP'], ['admin-signup', '👤 New Admin'], ['ledger', '⛓ Ledger'],
        ] as [Tab, string][]).map(([t, label]) => (
          <button key={t} onClick={() => setTab(t)}
            style={{ padding: '8px 18px', borderRadius: 6, border: 0, cursor: 'pointer', fontSize: 13, fontWeight: 600,
              background: tab === t ? '#fff' : 'transparent', color: tab === t ? 'var(--surface)' : 'var(--muted)',
              boxShadow: tab === t ? '0 1px 3px rgba(0,0,0,.1)' : 'none' }}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'base-url'  && <BaseUrlSettings />}
      {tab === 'smtp'  && <SmtpSettings />}
      {tab === 'mfa'   && <MfaPolicy />}
      {tab === 'hotp'  && <HotpProvision />}
      {tab === 'admin-signup' && <AdminSignup />}
      {tab === 'ledger'&& <LedgerPanel />}
    </div>
  );
}

// ── SMTP ──────────────────────────────────────────────────────
function SmtpSettings() {
  const [cfg, setCfg] = useState({ host: '', port: 587, secure: false, user: '', from: '', configured: false, hasPassword: false });
  const [pass, setPass] = useState('');
  const [testEmail, setTestEmail] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => { void load(); }, []);

  async function load() {
    const res = await fetch(`${API}/settings/smtp`, { headers: hdr() });
    const data = await res.json() as typeof cfg;
    setCfg(data);
  }

  async function save() {
    setBusy(true); setMsg('');
    try {
      const body: Record<string, unknown> = { host: cfg.host, port: cfg.port, secure: cfg.secure, user: cfg.user, from: cfg.from };
      if (pass) body.pass = pass;
      await fetch(`${API}/settings/smtp`, { method: 'PUT', headers: hdr(), body: JSON.stringify(body) });
      setMsg('✅ SMTP saved');
      setPass('');
      void load();
    } catch { setMsg('❌ Save failed'); } finally { setBusy(false); }
  }

  async function test() {
    setBusy(true); setMsg('');
    try {
      const res = await fetch(`${API}/settings/smtp/test`, { method: 'POST', headers: hdr(), body: JSON.stringify({ to: testEmail }) });
      const d = await res.json() as { success?: boolean; error?: string };
      setMsg(d.success ? `✅ Test email sent to ${testEmail}` : `❌ ${d.error ?? 'Failed'}`);
    } catch { setMsg('❌ Test failed'); } finally { setBusy(false); }
  }

  return (
    <Card title="SMTP Configuration">
      <Msg msg={msg} />
      <div style={fieldGrid}>
        <Input label="SMTP Host" value={cfg.host} onChange={v => setCfg({ ...cfg, host: v })} placeholder="smtp.gmail.com" />
        <Input label="Port" type="number" value={String(cfg.port)} onChange={v => setCfg({ ...cfg, port: parseInt(v) || 587 })} />
      </div>
      <div style={fieldGrid}>
        <Input label="Username" value={cfg.user} onChange={v => setCfg({ ...cfg, user: v })} placeholder="noreply@example.com" />
        <Input label="Password" type="password" value={pass} onChange={setPass} placeholder={cfg.hasPassword ? '•••••••• (enter new)' : 'Not set'} />
      </div>
      <div style={fieldGrid}>
        <Input label="From Address" value={cfg.from} onChange={v => setCfg({ ...cfg, from: v })} placeholder="SecureAuth <noreply@example.com>" />
        <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, marginTop: 22 }}>
          <input type="checkbox" checked={cfg.secure} onChange={e => setCfg({ ...cfg, secure: e.target.checked })} />
          Use SSL/TLS
        </label>
      </div>
      <div style={{ display: 'flex', gap: 12, marginTop: 20 }}>
        <Btn onClick={save} disabled={busy}>{busy ? 'Saving…' : 'Save SMTP'}</Btn>
      </div>
      <div style={{ borderTop: '1px solid var(--border-2)', marginTop: 24, paddingTop: 20 }}>
        <h3 style={{ fontSize: 15, fontWeight: 600, marginBottom: 12 }}>Test Email</h3>
        <div style={{ display: 'flex', gap: 8 }}>
          <Input label="Send test to" value={testEmail} onChange={setTestEmail} placeholder="you@example.com" />
          <Btn onClick={test} disabled={busy || !testEmail} style={{ marginTop: 22 }}>Send Test</Btn>
        </div>
      </div>
    </Card>
  );
}

// ── MFA Policy ────────────────────────────────────────────────
function MfaPolicy() {
  const [factors, setFactors] = useState<string[]>([]);
  const [policy, setPolicy]   = useState('optional');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => { void load(); }, []);
  async function load() {
    const res = await fetch(`${API}/settings/mfa-policy`, { headers: hdr() });
    const d = await res.json() as { mfa: { factors: string[]; policy: string } };
    setFactors(d.mfa?.factors ?? []);
    setPolicy(d.mfa?.policy ?? 'optional');
  }

  const allFactors = ['Totp', 'WebAuthn', 'UsbToken', 'Biometric', 'EmailOtp', 'SmsOtp', 'Hotp', 'BackupCode'];
  function toggle(f: string) {
    setFactors(prev => prev.includes(f) ? prev.filter(x => x !== f) : [...prev, f]);
  }

  async function save() {
    setBusy(true); setMsg('');
    try {
      await fetch(`${API}/settings/mfa-policy`, { method: 'PUT', headers: hdr(), body: JSON.stringify({ factors, policy }) });
      setMsg('✅ MFA policy updated');
    } catch { setMsg('❌ Failed'); } finally { setBusy(false); }
  }

  return (
    <Card title="MFA Policy">
      <Msg msg={msg} />
      <div style={{ marginBottom: 20 }}>
        <label style={{ fontSize: 13, fontWeight: 600, marginBottom: 8, display: 'block' }}>Enforcement Policy</label>
        <select value={policy} onChange={e => setPolicy(e.target.value)} style={selectStyle}>
          <option value="optional">Optional — user choice</option>
          <option value="mandatory">Mandatory — all users must use MFA</option>
          <option value="adaptive">Adaptive — required for high-risk actions only</option>
        </select>
      </div>
      <div>
        <label style={{ fontSize: 13, fontWeight: 600, marginBottom: 8, display: 'block' }}>Available Factors</label>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {allFactors.map(f => (
            <button key={f} onClick={() => toggle(f)}
              style={{
                padding: '8px 14px', borderRadius: 8, fontSize: 13, fontWeight: 600, cursor: 'pointer',
                border: factors.includes(f) ? '2px solid var(--brand)' : '2px solid var(--border)',
                background: factors.includes(f) ? '#f5f3ff' : '#fff',
                color: factors.includes(f) ? 'var(--brand)' : 'var(--muted)',
              }}>
              {factorIcon(f)} {f}
            </button>
          ))}
        </div>
      </div>
      <Btn onClick={save} disabled={busy} style={{ marginTop: 20 }}>{busy ? 'Saving…' : 'Save Policy'}</Btn>
    </Card>
  );
}

// ── HOTP Provisioning ─────────────────────────────────────────
function HotpProvision() {
  const [userId, setUserId] = useState('');
  const [label, setLabel]   = useState('');
  const [result, setResult] = useState<{ secret?: string; qrCode?: string; uri?: string; message?: string } | null>(null);
  const [busy, setBusy]     = useState(false);
  const [msg, setMsg]       = useState('');

  async function provision() {
    if (!userId) { setMsg('Enter a user ID'); return; }
    setBusy(true); setMsg(''); setResult(null);
    try {
      const res = await fetch(`${API}/settings/hotp/provision`, {
        method: 'POST', headers: hdr(),
        body: JSON.stringify({ userId, label }),
      });
      const d = await res.json() as typeof result & { error?: string };
      if (!res.ok) { setMsg(`❌ ${d.error ?? 'Failed'}`); return; }
      setResult(d);
      setMsg('✅ HOTP provisioned — QR shown once');
    } catch { setMsg('❌ Failed'); } finally { setBusy(false); }
  }

  return (
    <Card title="HOTP Provisioning">
      <Msg msg={msg} />
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 16 }}>
        Generate an HOTP (counter-based) authenticator secret and QR code for a user.
        The user scans this with Google Authenticator or any HOTP-compatible app.
      </p>
      <div style={fieldGrid}>
        <Input label="User ID" value={userId} onChange={setUserId} placeholder="e.g. jZJd1x0xO6AsK5Pv2tClZ" />
        <Input label="Label (optional)" value={label} onChange={setLabel} placeholder="e.g. John's work phone" />
      </div>
      <Btn onClick={provision} disabled={busy}>{busy ? 'Provisioning…' : 'Generate HOTP'}</Btn>
      {result?.qrCode && (
        <div style={{ marginTop: 24, textAlign: 'center' }}>
          <img src={result.qrCode} alt="HOTP QR Code" style={{ width: 200, borderRadius: 8 }} />
          <div style={{ marginTop: 12, fontSize: 12, color: 'var(--muted)' }}>Scan with Google Authenticator (HOTP mode)</div>
          <div style={{ marginTop: 8, fontFamily: 'monospace', fontSize: 12, background: 'var(--bg)', padding: 8, borderRadius: 6, wordBreak: 'break-all' }}>
            Secret: {result.secret}
          </div>
        </div>
      )}
    </Card>
  );
}

// ── Ledger ────────────────────────────────────────────────────
function LedgerPanel() {
  const [verify, setVerify] = useState<{ valid?: boolean; totalEntries?: number; brokenAt?: number | null; message?: string } | null>(null);
  const [entries, setEntries] = useState<Array<{ seq: number; event_key: string; entry_hash: string; prev_hash: string; created_at: string; user_id: string | null }>>([]);
  const [busy, setBusy] = useState(false);

  async function runVerify() {
    setBusy(true);
    const res = await fetch(`${API}/settings/ledger/verify`, { headers: hdr() });
    setVerify(await res.json() as typeof verify);
    setBusy(false);
  }

  async function loadEntries() {
    setBusy(true);
    const res = await fetch(`${API}/settings/ledger?pageSize=20`, { headers: hdr() });
    const d = await res.json() as { entries: typeof entries };
    setEntries(d.entries ?? []);
    setBusy(false);
  }

  useEffect(() => { void loadEntries(); }, []);

  return (
    <>
      <Card title="Hash-Chained Ledger">
        <div style={{ display: 'flex', gap: 12, marginBottom: 20 }}>
          <Btn onClick={runVerify} disabled={busy}>{busy ? 'Verifying…' : 'Verify Chain Integrity'}</Btn>
        </div>
        {verify && (
          <div style={{ padding: 16, borderRadius: 8, background: verify.valid ? 'var(--success-bg)' : 'var(--error-bg)', marginBottom: 20 }}>
            <div style={{ fontSize: 16, fontWeight: 700, color: verify.valid ? 'var(--success)' : 'var(--error)' }}>
              {verify.valid ? '✅ Chain intact' : '❌ Chain broken'}
            </div>
            <div style={{ fontSize: 13, color: 'var(--muted)', marginTop: 4 }}>{verify.message}</div>
            {verify.brokenAt && <div style={{ fontSize: 13, color: 'var(--error)', marginTop: 4 }}>Broken at entry #{verify.brokenAt}</div>}
          </div>
        )}
      </Card>
      <Card title="Recent Ledger Entries">
        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ background: 'var(--bg)' }}>
                {['#', 'Event', 'Hash (first 16)', 'Prev (first 16)', 'Time', 'User'].map(h => (
                  <th key={h} style={{ padding: '8px 12px', textAlign: 'left', fontWeight: 600, color: 'var(--muted)' }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {entries.map(e => (
                <tr key={e.seq} style={{ borderBottom: '1px solid var(--surface-2)' }}>
                  <td style={{ padding: '8px 12px', fontWeight: 600 }}>{e.seq}</td>
                  <td style={{ padding: '8px 12px', fontFamily: 'monospace' }}>{e.event_key}</td>
                  <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: 'var(--muted)' }}>{e.entry_hash.slice(0, 16)}…</td>
                  <td style={{ padding: '8px 12px', fontFamily: 'monospace', color: 'var(--muted)' }}>{e.prev_hash.slice(0, 16)}…</td>
                  <td style={{ padding: '8px 12px', color: 'var(--muted)', whiteSpace: 'nowrap' }}>{new Date(e.created_at).toLocaleString()}</td>
                  <td style={{ padding: '8px 12px', color: 'var(--muted)', fontFamily: 'monospace' }}>{e.user_id ? e.user_id.slice(0, 8) + '…' : '—'}</td>
                </tr>
              ))}
              {!entries.length && <tr><td colSpan={6} style={{ padding: 24, textAlign: 'center', color: 'var(--muted)' }}>No entries yet</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}

// ── Base URL Config ───────────────────────────────────────────
function BaseUrlSettings() {
  const [baseUrl, setBaseUrl] = useState('');
  const [corsOrigins, setCorsOrigins] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => { void load(); }, []);
  async function load() {
    const res = await fetch(`${API}/settings/base-url`, { headers: hdr() });
    const d = await res.json() as { baseUrl: string; corsOrigins: string[] };
    setBaseUrl(d.baseUrl ?? '');
    setCorsOrigins((d.corsOrigins ?? []).join(', '));
  }
  async function save() {
    setBusy(true); setMsg('');
    try {
      const origins = corsOrigins.split(',').map(s => s.trim()).filter(Boolean);
      await fetch(`${API}/settings/base-url`, { method: 'PUT', headers: hdr(), body: JSON.stringify({ baseUrl, corsOrigins: origins }) });
      setMsg('✅ Base URL updated. Restart the service for changes to take full effect.');
    } catch { setMsg('❌ Failed'); } finally { setBusy(false); }
  }
  return (
    <Card title="App Base URL & CORS">
      <Msg msg={msg} />
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 16 }}>
        The base URL is used as the OIDC issuer, WebAuthn RP origin, and in email links.
        Update this when deploying to a new domain or VPS IP.
      </p>
      <Input label="Base URL" value={baseUrl} onChange={setBaseUrl} placeholder="http://100.124.118.90:3001" />
      <div style={{ height: 12 }} />
      <Input label="CORS Allowed Origins (comma-separated)" value={corsOrigins} onChange={setCorsOrigins} placeholder="http://100.124.118.90:3001,http://100.124.118.90:3002" />
      <Btn onClick={save} disabled={busy} style={{ marginTop: 20 }}>{busy ? 'Saving…' : 'Save Base URL'}</Btn>
    </Card>
  );
}

// ── Admin Signup ──────────────────────────────────────────────
function AdminSignup() {
  const [email, setEmail]       = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm]   = useState('');
  const [name, setName]         = useState('');
  const [role, setRole]         = useState('admin');
  const [msg, setMsg]           = useState('');
  const [busy, setBusy]         = useState(false);

  async function signup() {
    if (!email || !password) { setMsg('❌ Email and password are required'); return; }
    if (password !== confirm) { setMsg('❌ Passwords do not match'); return; }
    if (password.length < 8) { setMsg('❌ Password must be at least 8 characters'); return; }
    setBusy(true); setMsg('');
    try {
      const adminToken = getAdminToken() ?? '';
      const res = await fetch(`${API}/admin/auth/signup`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ adminToken, email, password, name, role }),
      });
      const d = await res.json() as { success?: boolean; error?: string; message?: string };
      if (!res.ok || !d.success) {
        setMsg(`❌ ${d.error === 'email_already_exists' ? 'An admin with this email already exists' : d.error ?? 'Failed'}`);
        return;
      }
      setMsg(`✅ ${d.message ?? 'Admin account created'}`);
      setEmail(''); setPassword(''); setConfirm(''); setName('');
    } catch { setMsg('❌ Network error'); } finally { setBusy(false); }
  }

  return (
    <Card title="Create New Admin User">
      <Msg msg={msg} />
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 16 }}>
        Create a new admin or superadmin account. Only existing admins can create new admin accounts.
      </p>
      <div style={fieldGrid}>
        <Input label="Full Name" value={name} onChange={setName} placeholder="Jane Admin" />
        <Input label="Email Address" value={email} onChange={setEmail} placeholder="admin@example.com" />
      </div>
      <div style={fieldGrid}>
        <Input label="Password" type="password" value={password} onChange={setPassword} placeholder="Min. 8 chars" />
        <Input label="Confirm Password" type="password" value={confirm} onChange={setConfirm} placeholder="Repeat" />
      </div>
      <div style={{ marginBottom: 16 }}>
        <label style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-2)', marginBottom: 6, display: 'block' }}>Role</label>
        <select value={role} onChange={e => setRole(e.target.value)} style={selectStyle}>
          <option value="admin">Admin — manage users, roles, apps, settings</option>
          <option value="superadmin">Superadmin — full access including creating other admins</option>
        </select>
      </div>
      <Btn onClick={signup} disabled={busy}>{busy ? 'Creating…' : 'Create Admin Account'}</Btn>
    </Card>
  );
}

// ── UI helpers ────────────────────────────────────────────────
function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return <div style={{ background: '#fff', borderRadius: 12, padding: 24, boxShadow: '0 2px 12px rgba(0,0,0,.06)', marginBottom: 20 }}>
    <h2 style={{ fontSize: 18, fontWeight: 700, marginBottom: 16 }}>{title}</h2>
    {children}
  </div>;
}
function Msg({ msg }: { msg: string }) {
  if (!msg) return null;
  return <div style={{ padding: '10px 14px', borderRadius: 8, background: msg.includes('✅') ? 'var(--success-bg)' : 'var(--error-bg)', color: msg.includes('✅') ? 'var(--success)' : 'var(--error)', fontSize: 13, marginBottom: 16 }}>{msg}</div>;
}
function Input({ label, value, onChange, type, placeholder }: { label: string; value: string; onChange: (v: string) => void; type?: string; placeholder?: string }) {
  return <div><label style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--text-2)', marginBottom: 6 }}>{label}</label><input type={type ?? 'text'} value={value} onChange={e => onChange(e.target.value)} placeholder={placeholder} style={inputStyle} /></div>;
}
function Btn({ children, onClick, disabled, style }: { children: React.ReactNode; onClick?: () => void; disabled?: boolean; style?: React.CSSProperties }) {
  return <button onClick={onClick} disabled={disabled} style={{ padding: '10px 20px', borderRadius: 8, border: 0, background: 'var(--brand)', color: '#fff', fontWeight: 600, fontSize: 14, cursor: disabled ? 'wait' : 'pointer', ...style }}>{children}</button>;
}
function factorIcon(f: string) {
  const map: Record<string, string> = { Totp: '🔐', WebAuthn: '🔑', UsbToken: '🗝', Biometric: '👆', EmailOtp: '📧', SmsOtp: '📱', Hotp: '🔑', BackupCode: '🗝' };
  return map[f] ?? '📋';
}
const fieldGrid: React.CSSProperties = { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 };
const inputStyle: React.CSSProperties = { width: '100%', boxSizing: 'border-box', padding: '10px 12px', border: '1.5px solid var(--border)', borderRadius: 8, fontSize: 14, outline: 'none' };
const selectStyle: React.CSSProperties = { ...inputStyle, background: '#fff' };
