/**
 * SecureAuth Admin Console — Active Sessions Dashboard
 * Stripe-style card grid showing real-time session status with revoke controls.
 */
import React, { useEffect, useState, useCallback } from 'react';

interface Session {
  id: string; device_hash: string; created_at: string; last_seen_at: string;
  expires_at: string; label: string | null; primary_email: string | null; name: string | null;
}
interface OnlineUser {
  user_id: string; primary_email: string | null; name: string | null;
  last_sign_in_at: string | null; session_count: string;
}

const API = '/api/sessions';
const hdr = () => ({ Authorization: `Bearer ${localStorage.getItem('sa_admin_token') ?? ''}` });

export function SessionsPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [online, setOnline]     = useState<OnlineUser[]>([]);
  const [loading, setLoading]   = useState(true);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [tab, setTab]           = useState<'active' | 'online'>('active');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const load = useCallback(async () => {
    try {
      const [sRes, oRes] = await Promise.all([
        fetch(`${API}`, { headers: hdr() }),
        fetch(`${API}/online`, { headers: hdr() }),
      ]);
      const sData = await sRes.json() as { sessions: Session[] };
      const oData = await oRes.json() as { online: OnlineUser[] };
      setSessions(sData.sessions ?? []);
      setOnline(oData.online ?? []);
    } catch { /* ignore */ } finally { setLoading(false); }
  }, []);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!autoRefresh) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [autoRefresh, load]);

  async function revoke(id: string) {
    if (!confirm('Revoke this session immediately?')) return;
    setRevoking(id);
    await fetch(`${API}/${id}`, { method: 'DELETE', headers: hdr() });
    void load();
    setRevoking(null);
  }

  async function revokeAllForUser(userId: string) {
    if (!confirm('Revoke ALL sessions for this user?')) return;
    await fetch(`${API}/user/${userId}/all`, { method: 'DELETE', headers: hdr() });
    void load();
  }

  if (loading) return <div style={{ padding: 40, color: '#6e6e73' }}>Loading…</div>;

  const isOnline = (lastSeen: string) => {
    return Date.now() - new Date(lastSeen).getTime() < 5 * 60 * 1000;
  };

  return (
    <div style={{ padding: 32, fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <div>
          <h1 style={{ fontSize: 24, fontWeight: 700, margin: 0 }}>Active Sessions</h1>
          <p style={{ fontSize: 13, color: '#6e6e73', marginTop: 4 }}>Real-time session monitoring — auto-refreshes every 5s</p>
        </div>
        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
          <label style={{ fontSize: 13, display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
            <input type="checkbox" checked={autoRefresh} onChange={e => setAutoRefresh(e.target.checked)} />
            Auto-refresh
          </label>
          <div style={{ display: 'flex', gap: 4, background: '#f5f5f7', borderRadius: 8, padding: 3 }}>
            {(['active', 'online'] as const).map(t => (
              <button key={t} onClick={() => setTab(t)}
                style={{
                  padding: '6px 16px', borderRadius: 6, border: 0, cursor: 'pointer', fontSize: 13, fontWeight: 600,
                  background: tab === t ? '#fff' : 'transparent',
                  color: tab === t ? '#1c1c1e' : '#6e6e73',
                  boxShadow: tab === t ? '0 1px 3px rgba(0,0,0,.1)' : 'none',
                }}>
                {t === 'active' ? `Sessions (${sessions.length})` : `Online (${online.length})`}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Stats bar */}
      <div style={{ display: 'flex', gap: 16, marginBottom: 24 }}>
        <StatCard label="Active sessions" value={sessions.length} color="#6139F5" />
        <StatCard label="Online users" value={online.length} color="#1e8e3e" />
        <StatCard label="Expiring soon" value={sessions.filter(s => new Date(s.expires_at).getTime() - Date.now() < 10 * 60 * 1000).length} color="#ea8600" />
        <StatCard label="New devices" value={sessions.filter(s => !s.label).length} color="#d93025" />
      </div>

      {tab === 'active' ? (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: 16 }}>
          {sessions.map(s => {
            const online = isOnline(s.last_seen_at);
            const expiresIn = Math.round((new Date(s.expires_at).getTime() - Date.now()) / 60000);
            return (
              <div key={s.id} style={{ background: '#fff', borderRadius: 12, padding: 20, boxShadow: '0 1px 6px rgba(0,0,0,.06)', border: '1px solid #f0f0f0' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', marginBottom: 12 }}>
                  <div>
                    <div style={{ fontSize: 14, fontWeight: 600 }}>{s.label ?? 'Unknown device'}</div>
                    <div style={{ fontSize: 12, color: '#6e6e73', marginTop: 2 }}>{s.primary_email ?? s.name ?? s.device_hash.slice(0, 16) + '…'}</div>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <span style={{ width: 8, height: 8, borderRadius: '50%', background: online ? '#1e8e3e' : '#8e8e93', boxShadow: online ? '0 0 6px #1e8e3e' : 'none' }} />
                    <span style={{ fontSize: 11, fontWeight: 600, color: online ? '#1e8e3e' : '#8e8e93' }}>{online ? 'Online' : 'Idle'}</span>
                  </div>
                </div>
                <div style={{ fontSize: 11, color: '#8e8e93', marginBottom: 8 }}>
                  Created {new Date(s.created_at).toLocaleString()}
                </div>
                <div style={{ fontSize: 11, color: expiresIn < 10 ? '#ea8600' : '#8e8e93', marginBottom: 12 }}>
                  Expires in {expiresIn} min
                </div>
                <button
                  onClick={() => revoke(s.id)} disabled={revoking === s.id}
                  style={{
                    width: '100%', padding: '8px 12px', borderRadius: 6, border: '1px solid #d93025',
                    background: revoking === s.id ? '#fce8e6' : '#fff', color: '#d93025',
                    fontSize: 12, fontWeight: 600, cursor: revoking === s.id ? 'wait' : 'pointer',
                  }}>
                  {revoking === s.id ? 'Revoking…' : 'Revoke session'}
                </button>
              </div>
            );
          })}
          {!sessions.length && <div style={{ color: '#6e6e73', padding: 40, textAlign: 'center' }}>No active sessions</div>}
        </div>
      ) : (
        <div style={{ background: '#fff', borderRadius: 12, boxShadow: '0 2px 12px rgba(0,0,0,.06)', overflow: 'hidden' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr style={{ background: '#f5f5f7', borderBottom: '1px solid #e5e5ea' }}>
                {['User', 'Email', 'Last sign-in', 'Sessions', 'Actions'].map(h => (
                  <th key={h} style={{ padding: '12px 16px', textAlign: 'left', fontWeight: 600, color: '#6e6e73' }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {online.map(u => (
                <tr key={u.user_id} style={{ borderBottom: '1px solid #f0f0f0' }}>
                  <td style={{ padding: '12px 16px', fontWeight: 500 }}>{u.name ?? '—'}</td>
                  <td style={{ padding: '12px 16px', color: '#6e6e73' }}>{u.primary_email ?? '—'}</td>
                  <td style={{ padding: '12px 16px', color: '#6e6e73' }}>{u.last_sign_in_at ? new Date(u.last_sign_in_at).toLocaleString() : '—'}</td>
                  <td style={{ padding: '12px 16px' }}><span style={badge(u.session_count)}>{u.session_count}</span></td>
                  <td style={{ padding: '12px 16px' }}>
                    <button onClick={() => revokeAllForUser(u.user_id)}
                      style={{ padding: '4px 10px', borderRadius: 6, border: '1px solid #d93025', background: '#fff', color: '#d93025', fontSize: 11, fontWeight: 600, cursor: 'pointer' }}>
                      Revoke all
                    </button>
                  </td>
                </tr>
              ))}
              {!online.length && <tr><td colSpan={5} style={{ padding: 32, textAlign: 'center', color: '#6e6e73' }}>No users online</td></tr>}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function badge(count: string) {
  return { padding: '2px 8px', borderRadius: 20, fontSize: 11, fontWeight: 600, background: '#e6f4ea', color: '#1e8e3e' };
}

function StatCard({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div style={{ background: '#fff', borderRadius: 10, padding: '12px 16px', boxShadow: '0 1px 6px rgba(0,0,0,.06)', minWidth: 120 }}>
      <div style={{ fontSize: 22, fontWeight: 700, color }}>{value}</div>
      <div style={{ fontSize: 11, color: '#6e6e73', marginTop: 2 }}>{label}</div>
    </div>
  );
}
