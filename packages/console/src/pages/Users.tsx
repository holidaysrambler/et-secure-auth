import { getAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';

interface User {
  id: string; username: string | null; primary_email: string | null;
  name: string | null; status: string; is_suspended: boolean;
  created_at: string; last_sign_in_at: string | null;
}

const API = '/api';
const headers = () => ({ Authorization: `Bearer ${getAdminToken() ?? ''}`, 'Content-Type': 'application/json' });

export function UsersPage() {
  const [users, setUsers]     = useState<User[]>([]);
  const [total, setTotal]     = useState(0);
  const [page, setPage]       = useState(1);
  const [search, setSearch]   = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const qs = new URLSearchParams({ page: String(page), pageSize: '20', ...(search && { search }) });
      const res = await fetch(`${API}/users?${qs}`, { headers: headers() });
      const data = await res.json() as { users: User[]; total: number };
      setUsers(data.users ?? []);
      setTotal(data.total ?? 0);
    } finally { setLoading(false); }
  };

  useEffect(() => { void load(); }, [page, search]);

  const toggleSuspend = async (u: User) => {
    await fetch(`${API}/users/${u.id}/suspend`, {
      method: 'PATCH', headers: headers(),
      body: JSON.stringify({ isSuspended: !u.is_suspended }),
    });
    void load();
  };

  const deleteUser = async (id: string) => {
    if (!confirm('Delete this user? This cannot be undone.')) return;
    await fetch(`${API}/users/${id}`, { method: 'DELETE', headers: headers() });
    void load();
  };

  return (
    <div style={{ padding: 32 }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 24 }}>Users</h1>

      <div style={{ display: 'flex', gap: 12, marginBottom: 20 }}>
        <input
          value={search} onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          placeholder="Search by name, email, username…"
          style={{ flex: 1, padding: '10px 14px', border: '1.5px solid var(--border)', borderRadius: 8, fontSize: 14 }}
        />
      </div>

      {loading ? <p>Loading…</p> : (
        <>
          <div style={{ background: '#fff', borderRadius: 12, boxShadow: '0 2px 12px rgba(0,0,0,.06)', overflow: 'hidden' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr style={{ background: 'var(--bg)', borderBottom: '1px solid var(--border-2)' }}>
                  {['Name', 'Email', 'Username', 'Status', 'Last Sign-in', 'Actions'].map((h) => (
                    <th key={h} style={{ padding: '12px 16px', textAlign: 'left', fontWeight: 600, color: 'var(--muted)' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} style={{ borderBottom: '1px solid var(--surface-2)' }}>
                    <td style={{ padding: '12px 16px' }}>{u.name ?? '—'}</td>
                    <td style={{ padding: '12px 16px', color: 'var(--text-2)' }}>{u.primary_email ?? '—'}</td>
                    <td style={{ padding: '12px 16px' }}>{u.username ?? '—'}</td>
                    <td style={{ padding: '12px 16px' }}>
                      <span style={{
                        padding: '2px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600,
                        background: u.is_suspended ? 'var(--error-bg)' : 'var(--success-bg)',
                        color: u.is_suspended ? 'var(--error)' : 'var(--success)',
                      }}>
                        {u.is_suspended ? 'Suspended' : u.status}
                      </span>
                    </td>
                    <td style={{ padding: '12px 16px', color: 'var(--muted)' }}>
                      {u.last_sign_in_at ? new Date(u.last_sign_in_at).toLocaleDateString() : 'Never'}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <button onClick={() => toggleSuspend(u)} style={btnStyle(u.is_suspended ? 'var(--success)' : 'var(--warning)')}>
                        {u.is_suspended ? 'Unsuspend' : 'Suspend'}
                      </button>
                      {' '}
                      <button onClick={() => deleteUser(u.id)} style={btnStyle('var(--error)')}>Delete</button>
                    </td>
                  </tr>
                ))}
                {!users.length && (
                  <tr><td colSpan={6} style={{ padding: 32, textAlign: 'center', color: 'var(--muted)' }}>No users found</td></tr>
                )}
              </tbody>
            </table>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 16, fontSize: 13, color: 'var(--muted)' }}>
            <span>{total} total users</span>
            <div style={{ display: 'flex', gap: 8 }}>
              <button onClick={() => setPage((p) => Math.max(1, p - 1))} disabled={page === 1} style={pgBtn}>← Prev</button>
              <span style={{ padding: '4px 8px' }}>Page {page}</span>
              <button onClick={() => setPage((p) => p + 1)} disabled={users.length < 20} style={pgBtn}>Next →</button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

const btnStyle = (color: string): React.CSSProperties => ({
  padding: '4px 10px', borderRadius: 6, border: `1px solid ${color}`,
  color, background: 'transparent', cursor: 'pointer', fontSize: 12, fontWeight: 500,
});
const pgBtn: React.CSSProperties = {
  padding: '4px 10px', borderRadius: 6, border: '1px solid var(--border)',
  background: '#fff', cursor: 'pointer', fontSize: 12,
};
