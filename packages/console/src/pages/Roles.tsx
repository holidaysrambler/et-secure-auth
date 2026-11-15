import { getAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';

interface Role {
  id: string; name: string; description: string | null;
  type: string; is_default: boolean; user_count: number; created_at: string;
}

const API = '/api';
const headers = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}`, 'Content-Type': 'application/json' });

export function RolesPage() {
  const [roles, setRoles]       = useState<Role[]>([]);
  const [loading, setLoading]   = useState(true);
  const [creating, setCreating] = useState(false);
  const [form, setForm]         = useState({ name: '', description: '', type: 'User' });
  const [error, setError]       = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    const res = await fetch(`${API}/roles`, { headers: headers() });
    const data = await res.json() as { roles: Role[] };
    setRoles(data.roles ?? []);
    setLoading(false);
  };

  useEffect(() => { void load(); }, []);

  const createRole = async () => {
    if (!form.name) { setError('Name is required'); return; }
    const res = await fetch(`${API}/roles`, {
      method: 'POST', headers: headers(),
      body: JSON.stringify({ name: form.name, description: form.description, type: form.type }),
    });
    const data = await res.json() as { error?: string };
    if (!res.ok) { setError(data.error ?? 'Failed'); return; }
    setCreating(false); setForm({ name: '', description: '', type: 'User' }); setError(null);
    void load();
  };

  const deleteRole = async (id: string) => {
    if (!confirm('Delete this role?')) return;
    await fetch(`${API}/roles/${id}`, { method: 'DELETE', headers: headers() });
    void load();
  };

  return (
    <div style={{ padding: 32 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Roles & Permissions</h1>
        <button onClick={() => setCreating(true)} style={primaryBtn}>+ Create role</button>
      </div>

      {creating && (
        <div style={modal}>
          <div style={modalBox}>
            <h2 style={{ marginBottom: 16, fontWeight: 700 }}>Create role</h2>
            {error && <div style={{ color: 'var(--error)', marginBottom: 12, fontSize: 13 }}>{error}</div>}
            <label style={lbl}>Name</label>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} style={inp} placeholder="e.g. editor" />
            <label style={lbl}>Description</label>
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} style={inp} placeholder="Optional" />
            <label style={lbl}>Type</label>
            <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })} style={inp}>
              <option value="User">User</option>
              <option value="MachineToMachine">Machine to Machine</option>
            </select>
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              <button onClick={createRole} style={primaryBtn}>Create</button>
              <button onClick={() => { setCreating(false); setError(null); }} style={secondBtn}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {loading ? <p>Loading…</p> : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 16 }}>
          {roles.map((r) => (
            <div key={r.id} style={card}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                <div>
                  <div style={{ fontWeight: 700, fontSize: 15 }}>{r.name}</div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>{r.description ?? 'No description'}</div>
                </div>
                {r.is_default && (
                  <span style={{ fontSize: 11, background: 'var(--info-bg)', color: 'var(--info)', padding: '2px 8px', borderRadius: 20 }}>Default</span>
                )}
              </div>
              <div style={{ marginTop: 16, display: 'flex', gap: 8, fontSize: 12, color: 'var(--muted)' }}>
                <span>👤 {r.type}</span>
                <span>·</span>
                <span>{r.user_count} users</span>
              </div>
              <div style={{ marginTop: 12 }}>
                <button onClick={() => deleteRole(r.id)} style={{ ...secondBtn, fontSize: 12, padding: '4px 10px' }}>Delete</button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

const primaryBtn: React.CSSProperties = {
  padding: '8px 16px', background: 'var(--brand)', color: '#fff',
  border: 'none', borderRadius: 8, fontWeight: 600, fontSize: 14, cursor: 'pointer',
};
const secondBtn: React.CSSProperties = {
  padding: '8px 16px', background: 'transparent', color: 'var(--brand)',
  border: '1.5px solid var(--brand)', borderRadius: 8, fontWeight: 600, fontSize: 14, cursor: 'pointer',
};
const card: React.CSSProperties = {
  background: '#fff', borderRadius: 12, padding: '20px',
  boxShadow: '0 2px 12px rgba(0,0,0,.06)',
};
const modal: React.CSSProperties = {
  position: 'fixed', inset: 0, background: 'rgba(0,0,0,.4)',
  display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 999,
};
const modalBox: React.CSSProperties = {
  background: '#fff', borderRadius: 12, padding: 32, width: 400, maxWidth: '90vw',
};
const lbl: React.CSSProperties = { display: 'block', fontSize: 13, fontWeight: 500, color: 'var(--muted)', marginBottom: 6, marginTop: 12 };
const inp: React.CSSProperties = { width: '100%', padding: '10px 12px', border: '1.5px solid var(--border)', borderRadius: 8, fontSize: 14 };
