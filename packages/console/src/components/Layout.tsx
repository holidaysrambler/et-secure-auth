import React, { useEffect, useState } from 'react';
import { Outlet, NavLink, useNavigate } from 'react-router-dom';

const nav = [
  { to: '/dashboard',     icon: '01', label: 'Dashboard' },
  { to: '/users',         icon: '02', label: 'Users' },
  { to: '/sessions',     icon: '03', label: 'Active Sessions' },
  { to: '/roles',         icon: '04', label: 'Roles & Permissions' },
  { to: '/applications',  icon: '05', label: 'Applications' },
  { to: '/organizations', icon: '06', label: 'Organizations' },
  { to: '/settings',      icon: '07', label: 'Settings' },
  { to: '/logs',          icon: '08', label: 'Audit Logs' },
];

export function Layout() {
  const navigate = useNavigate();
  const [ready, setReady] = useState(false);
  const [remaining, setRemaining] = useState<number | null>(null);
  const token = localStorage.getItem('sa_admin_token');
  useEffect(() => {
    if (!token) { navigate('/login', { replace: true }); return; }
    fetch('/api/admin/auth/session', { headers: { Authorization: `Bearer ${token}` } })
      .then(async (r) => {
        if (!r.ok) throw new Error('expired');
        const data = await r.json() as { expiresAt: string };
        setRemaining(Math.max(0, new Date(data.expiresAt).getTime() - Date.now()));
        setReady(true);
      })
      .catch(() => { localStorage.removeItem('sa_admin_token'); navigate('/login', { replace: true }); });
  }, [navigate, token]);
  useEffect(() => {
    if (!ready) return;
    const timer = window.setInterval(() => setRemaining((value) => value === null ? null : Math.max(0, value - 1000)), 1000);
    return () => window.clearInterval(timer);
  }, [ready]);
  useEffect(() => { if (remaining === 0) { localStorage.removeItem('sa_admin_token'); navigate('/login', { replace: true }); } }, [remaining, navigate]);
  async function logout() {
    await fetch('/api/admin/auth/logout', { method: 'POST', headers: { Authorization: `Bearer ${token ?? ''}` } });
    localStorage.removeItem('sa_admin_token'); navigate('/login', { replace: true });
  }
  if (!ready) return <div style={{ padding: 40, fontFamily: 'sans-serif' }}>Checking admin session…</div>;
  return (
    <div className="console-layout" style={{ fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif' }}>
      {/* Sidebar */}
      <aside className="console-sidebar">
        <div style={{ padding: '24px 20px 20px', borderBottom: '1px solid #2c2c2e' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div style={{
              width: 32, height: 32, borderRadius: 8, background: '#6139F5',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontWeight: 700, fontSize: 14,
            }}>SA</div>
            <div>
              <div style={{ fontWeight: 700, fontSize: 15 }}>SecureAuth</div>
              <div style={{ fontSize: 11, color: '#8e8e93' }}>Admin Console</div>
            </div>
          </div>
        </div>
        <nav style={{ padding: '12px 0', flex: 1 }}>
          {nav.map(({ to, icon, label }) => (
            <NavLink key={to} to={to} style={({ isActive }) => ({
              display: 'flex', alignItems: 'center', gap: 10,
              padding: '10px 20px', textDecoration: 'none', fontSize: 14,
              color: isActive ? '#fff' : '#8e8e93',
              background: isActive ? 'rgba(97,57,245,.25)' : 'transparent',
              borderLeft: isActive ? '3px solid #6139F5' : '3px solid transparent',
              transition: 'all .15s',
            })}>
              <span aria-hidden="true" style={{ width: 20, textAlign: 'center', fontSize: 12, fontWeight: 700 }}>{icon}</span>
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="console-footer" style={{ padding: '16px 20px', borderTop: '1px solid #2c2c2e', fontSize: 11, color: '#636366' }}>
          <div>Session <strong style={{ color: remaining !== null && remaining < 120000 ? '#ffb84d' : '#fff' }}>{remaining === null ? '—' : `${Math.floor(remaining / 60000)}m ${Math.floor((remaining % 60000) / 1000)}s`}</strong></div>
          <button aria-label="Sign out of admin console" onClick={logout} style={{ marginTop: 8, padding: 0, border: 0, background: 'none', color: '#a9a9b0', cursor: 'pointer', fontSize: 11 }}>Sign out</button>
        </div>
      </aside>

      {/* Main content */}
      <main className="console-main">
        <Outlet />
      </main>
    </div>
  );
}
