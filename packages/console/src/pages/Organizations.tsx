import { getAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';

interface Org { id: string; name: string; description: string | null; mfa_policy: string; require_mfa: boolean; member_count: number; created_at: string }
const API = '/api';
const headers = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}`, 'Content-Type': 'application/json' });

export function OrganizationsPage() {
  const [orgs, setOrgs]       = useState<Org[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [form, setForm]       = useState({ name: '', description: '', mfaPolicy: 'optional' });
  const [error, setError]     = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    const res = await fetch(`${API}/organizations`, { headers: headers() });
    const d = await res.json() as { organizations: Org[] };
    setOrgs(d.organizations ?? []);
    setLoading(false);
  };
  useEffect(() => { void load(); }, []);

  const createOrg = async () => {
    if (!form.name) { setError('Name is required'); return; }
    const res = await fetch(`${API}/organizations`, { method: 'POST', headers: headers(), body: JSON.stringify({ name: form.name, description: form.description, mfaPolicy: form.mfaPolicy }) });
    const d = await res.json() as { error?: string };
    if (!res.ok) { setError(d.error ?? 'Failed'); return; }
    setCreating(false); setError(null); void load();
  };

  const mfaBadge = (policy: string, required: boolean): React.ReactNode => {
    const color = required ? 'var(--error)' : policy === 'mandatory' ? 'var(--warning)' : 'var(--success)';
    const label = required ? 'MFA Required' : policy.charAt(0).toUpperCase() + policy.slice(1);
    return <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 20, background: `${color}22`, color }}>{label}</span>;
  };

  return (
    <div style={{ padding: 32 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Organizations</h1>
        <button onClick={() => setCreating(true)} style={primaryBtn}>+ Create organization</button>
      </div>

      {creating && (
        <div style={modal}>
          <div style={modalBox}>
            <h2 style={{ fontWeight: 700, marginBottom: 16 }}>Create organization</h2>
            {error && <div style={{ color: 'var(--error)', marginBottom: 12, fontSize: 13 }}>{error}</div>}
            <label style={lbl}>Name</label>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} style={inp} placeholder="Acme Corp" />
            <label style={lbl}>Description</label>
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} style={inp} placeholder="Optional" />
            <label style={lbl}>MFA Policy</label>
            <select value={form.mfaPolicy} onChange={(e) => setForm({ ...form, mfaPolicy: e.target.value })} style={inp}>
              <option value="optional">Optional</option>
              <option value="mandatory">Mandatory</option>
              <option value="adaptive">Adaptive</option>
            </select>
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              <button onClick={createOrg} style={primaryBtn}>Create</button>
              <button onClick={() => { setCreating(false); setError(null); }} style={secondBtn}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {loading ? <p>Loading…</p> : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 16 }}>
          {orgs.map((o) => (
            <div key={o.id} style={{ background: '#fff', borderRadius: 12, padding: 20, boxShadow: '0 2px 12px rgba(0,0,0,.06)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div style={{ fontWeight: 700, fontSize: 15 }}>{o.name}</div>
                {mfaBadge(o.mfa_policy, o.require_mfa)}
              </div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>{o.description ?? 'No description'}</div>
              <div style={{ marginTop: 12, fontSize: 13, color: 'var(--muted)' }}>👥 {o.member_count} members</div>
            </div>
          ))}
          {!orgs.length && <p style={{ color: 'var(--muted)' }}>No organizations yet.</p>}
        </div>
      )}
    </div>
  );
}

const primaryBtn: React.CSSProperties = { padding: '8px 16px', background: 'var(--brand)', color: '#fff', border: 'none', borderRadius: 8, fontWeight: 600, fontSize: 14, cursor: 'pointer' };
const secondBtn: React.CSSProperties  = { padding: '8px 16px', background: 'transparent', color: 'var(--brand)', border: '1.5px solid var(--brand)', borderRadius: 8, fontWeight: 600, fontSize: 14, cursor: 'pointer' };
const modal: React.CSSProperties     = { position: 'fixed', inset: 0, background: 'rgba(0,0,0,.4)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 999 };
const modalBox: React.CSSProperties  = { background: '#fff', borderRadius: 12, padding: 32, width: 420, maxWidth: '90vw' };
const lbl: React.CSSProperties       = { display: 'block', fontSize: 13, fontWeight: 500, color: 'var(--muted)', marginBottom: 6, marginTop: 12 };
const inp: React.CSSProperties       = { width: '100%', padding: '10px 12px', border: '1.5px solid var(--border)', borderRadius: 8, fontSize: 14 };
