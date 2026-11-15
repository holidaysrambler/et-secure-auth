/**
 * SecureAuth Admin Console — Pending Device Approvals
 * Shows onboarding requests awaiting admin approval.
 */
import React, { useState, useEffect } from 'react';

interface PendingRequest {
  id: string; email: string; deviceName: string; platform: string;
  createdAt: string; expiresIn: number;
}

const API = '/api/onboarding';
const hdr = () => ({ Authorization: `Bearer ${localStorage.getItem('sa_admin_token') ?? ''}` });

export function PendingDevicesPage() {
  const [pending, setPending] = useState<PendingRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [acting, setActing] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await fetch(`${API}/pending`, { headers: hdr() });
      const data = await res.json() as { pending: PendingRequest[] };
      setPending(data.pending ?? []);
    } catch { /* ignore */ } finally { setLoading(false); }
  };

  useEffect(() => {
    void load();
    const t = setInterval(load, 10000); // auto-refresh
    return () => clearInterval(t);
  }, []);

  async function approve(id: string) {
    setActing(id);
    await fetch(`${API}/approve/${id}`, { method: 'POST', headers: hdr() });
    void load();
    setActing(null);
  }

  async function reject(id: string) {
    if (!confirm('Reject this device request?')) return;
    setActing(id);
    await fetch(`${API}/reject/${id}`, { method: 'POST', headers: hdr() });
    void load();
    setActing(null);
  }

  if (loading) return <div style={{ padding: 40, color: 'var(--muted)' }}>Loading…</div>;

  return (
    <div style={{ padding: 32, fontFamily: 'var(--font-sans)' }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 4 }}>Pending Device Approvals</h1>
      <p style={{ fontSize: 13, color: 'var(--muted)', marginBottom: 24 }}>
        New devices requesting access to SecureAuth. Auto-refreshes every 10s.
      </p>

      {pending.length === 0 ? (
        <div style={{ padding: 40, textAlign: 'center', background: 'var(--surface)',
          borderRadius: 'var(--radius)', color: 'var(--muted)', fontSize: 14 }}>
          No pending device requests
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: 16 }}>
          {pending.map(r => (
            <div key={r.id} style={{ background: 'var(--surface)', borderRadius: 'var(--radius)',
              padding: 20, boxShadow: 'var(--shadow-sm)', border: '1px solid var(--border-2)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', marginBottom: 12 }}>
                <div>
                  <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--text)' }}>{r.email}</div>
                  <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 2 }}>{r.deviceName}</div>
                </div>
                <span style={{ padding: '3px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600,
                  background: 'var(--warning-bg)', color: 'var(--warning)' }}>
                  {r.platform}
                </span>
              </div>
              <div style={{ fontSize: 11, color: 'var(--muted-2)', marginBottom: 12 }}>
                Requested {new Date(r.createdAt).toLocaleString()} · Expires in {Math.round(r.expiresIn / 60)}min
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button onClick={() => approve(r.id)} disabled={acting === r.id}
                  style={{ flex: 1, padding: '8px 12px', borderRadius: 'var(--radius-sm)',
                    border: 0, background: 'var(--brand)', color: '#fff', fontWeight: 600,
                    fontSize: 12, cursor: acting === r.id ? 'wait' : 'pointer' }}>
                  {acting === r.id ? 'Approving…' : 'Approve'}
                </button>
                <button onClick={() => reject(r.id)} disabled={acting === r.id}
                  style={{ flex: 1, padding: '8px 12px', borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--error)', background: 'transparent', color: 'var(--error)',
                    fontWeight: 600, fontSize: 12, cursor: acting === r.id ? 'wait' : 'pointer' }}>
                  Reject
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
