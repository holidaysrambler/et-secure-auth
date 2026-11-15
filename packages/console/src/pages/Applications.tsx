import { getAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';

interface App { id: string; name: string; type: string; description: string | null; created_at: string }
const API = '/api';
const headers = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}`, 'Content-Type': 'application/json' });

export function ApplicationsPage() {
  const [apps, setApps]       = useState<App[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [newSecret, setNewSecret] = useState<string | null>(null);
  const [form, setForm] = useState({ name: '', type: 'SPA', redirectUris: '', description: '' });
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    const res = await fetch(`${API}/applications`, { headers: headers() });
    const d = await res.json() as { applications: App[] };
    setApps(d.applications ?? []);
    setLoading(false);
  };
  useEffect(() => { void load(); }, []);

  const createApp = async () => {
    if (!form.name) { setError('Name is required'); return; }
    const res = await fetch(`${API}/applications`, {
      method: 'POST', headers: headers(),
      body: JSON.stringify({
        name: form.name, type: form.type, description: form.description,
        redirectUris: form.redirectUris.split('\n').map((u) => u.trim()).filter(Boolean),
      }),
    });
    const d = await res.json() as { error?: string; secret?: string };
    if (!res.ok) { setError(d.error ?? 'Failed'); return; }
    setCreating(false);
    setNewSecret(d.secret ?? null);
    void load();
  };

  const deleteApp = async (id: string) => {
    if (!confirm('Delete this application?')) return;
    await fetch(`${API}/applications/${id}`, { method: 'DELETE', headers: headers() });
    void load();
  };

  const typeColors: Record<string, string> = {
    SPA: 'var(--info)', Traditional: 'var(--success)', Native: 'var(--warning)', MachineToMachine: 'var(--brand)',
  };

  return (
    <div style={{ padding: 32 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <h1 style={{ fontSize: 24, fontWeight: 700 }}>Applications</h1>
        <button onClick={() => setCreating(true)} style={primaryBtn}>+ Create application</button>
      </div>

      {newSecret && (
        <div style={{ background: 'var(--warning-bg)', border: '1px solid var(--warning)', borderRadius: 10, padding: 20, marginBottom: 24 }}>
          <strong>⚠️ Save this client secret — it will not be shown again:</strong>
          <code style={{ display: 'block', marginTop: 8, padding: 12, background: '#fff', borderRadius: 6, fontFamily: 'monospace', wordBreak: 'break-all' }}>{newSecret}</code>
          <button onClick={() => setNewSecret(null)} style={{ marginTop: 10, ...secondBtn }}>I've saved it</button>
        </div>
      )}

      {creating && (
        <div style={modal}>
          <div style={modalBox}>
            <h2 style={{ fontWeight: 700, marginBottom: 16 }}>Create application</h2>
            {error && <div style={{ color: 'var(--error)', marginBottom: 12, fontSize: 13 }}>{error}</div>}
            <label style={lbl}>Name</label>
            <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} style={inp} placeholder="My App" />
            <label style={lbl}>Type</label>
            <select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })} style={inp}>
              <option value="SPA">Single Page App (SPA)</option>
              <option value="Traditional">Traditional Web App</option>
              <option value="Native">Native App</option>
              <option value="MachineToMachine">Machine to Machine</option>
            </select>
            <label style={lbl}>Redirect URIs (one per line)</label>
            <textarea value={form.redirectUris} onChange={(e) => setForm({ ...form, redirectUris: e.target.value })}
              style={{ ...inp, height: 80, resize: 'vertical' }} placeholder="https://yourapp.com/callback" />
            <label style={lbl}>Description</label>
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} style={inp} placeholder="Optional" />
            <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
              <button onClick={createApp} style={primaryBtn}>Create</button>
              <button onClick={() => { setCreating(false); setError(null); }} style={secondBtn}>Cancel</button>
            </div>
          </div>
        </div>
      )}

      {loading ? <p>Loading…</p> : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 16 }}>
          {apps.map((a) => (
            <div key={a.id} style={{ background: '#fff', borderRadius: 12, padding: 20, boxShadow: '0 2px 12px rgba(0,0,0,.06)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <div style={{ fontWeight: 700, fontSize: 15 }}>{a.name}</div>
                <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 20, background: `${typeColors[a.type] ?? 'var(--muted-2)'}22`, color: typeColors[a.type] ?? 'var(--muted-2)' }}>{a.type}</span>
              </div>
              <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>{a.description ?? 'No description'}</div>
              <div style={{ marginTop: 12, fontFamily: 'monospace', fontSize: 11, color: 'var(--muted-2)', wordBreak: 'break-all' }}>ID: {a.id}</div>
              <div style={{ marginTop: 12 }}>
                <button onClick={() => deleteApp(a.id)} style={{ fontSize: 12, padding: '4px 10px', background: 'transparent', border: '1px solid var(--error)', color: 'var(--error)', borderRadius: 6, cursor: 'pointer' }}>Delete</button>
              </div>
            </div>
          ))}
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
