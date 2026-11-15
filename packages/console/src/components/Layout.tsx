import { getAdminToken, clearAdminToken } from '../lib/secureStore.js';
import React, { useEffect, useState } from 'react';
import { Outlet, NavLink, useNavigate } from 'react-router-dom';
import { initTheme, getTheme, setTheme, type Theme } from '../lib/theme.js';
import {
  IconActivity, IconUsers, IconSettings, IconDatabase, IconBuilding,
  IconClipboard, IconLogOut, IconShieldCheck, IconSun, IconMoon, IconMonitor,
  IconCode, IconStar, IconDeviceApproval,
} from '../lib/icons.js';
import '../styles/tokens.css';

initTheme();

const nav = [
  { to: '/dashboard',       Icon: IconActivity,      label: 'Dashboard' },
  { to: '/users',           Icon: IconUsers,          label: 'Users' },
  { to: '/sessions',        Icon: IconShieldCheck,    label: 'Active Sessions' },
  { to: '/device-approvals', Icon: IconDeviceApproval, label: 'Device Approvals' },
  { to: '/pending-devices', Icon: IconDatabase,       label: 'Pending Devices' },
  { to: '/roles',           Icon: IconStar,           label: 'Roles & Permissions' },
  { to: '/applications',    Icon: IconCode,           label: 'Applications' },
  { to: '/organizations',   Icon: IconBuilding,       label: 'Organizations' },
  { to: '/settings',        Icon: IconSettings,       label: 'Settings' },
  { to: '/logs',            Icon: IconClipboard,      label: 'Audit Logs' },
];

function ThemeBtn() {
  const [t, setT] = useState<Theme>(getTheme());
  function cycle() {
    const next: Theme = t === 'light' ? 'dark' : t === 'dark' ? 'system' : 'light';
    setTheme(next); setT(next);
  }
  const Icon = t === 'light' ? IconSun : t === 'dark' ? IconMoon : IconMonitor;
  return (
    <button onClick={cycle} title="Toggle theme"
      style={{ display:'flex', alignItems:'center', gap:6, padding:'6px 8px',
        border:'none', background:'transparent', cursor:'pointer',
        color:'var(--muted)', fontSize:11, fontWeight:500 }}>
      <Icon size={14} /> {t.charAt(0).toUpperCase() + t.slice(1)}
    </button>
  );
}

export function Layout() {
  const navigate = useNavigate();
  const [ready, setReady] = useState(false);
  const [remaining, setRemaining] = useState<number | null>(null);
  const [adminName, setAdminName] = useState('');
  const token = getAdminToken();

  useEffect(() => {
    if (!token) { navigate('/login', { replace: true }); return; }
    setAdminName(localStorage.getItem('sa_admin_name') ?? localStorage.getItem('sa_admin_email') ?? 'Admin');
    fetch('/api/admin/auth/session', { headers: { Authorization: `Bearer ${token}` } })
      .then(async (r) => {
        if (!r.ok) throw new Error('expired');
        const data = await r.json() as { expiresAt: string };
        setRemaining(Math.max(0, new Date(data.expiresAt).getTime() - Date.now()));
        setReady(true);
      })
      .catch(() => { clearAdminToken(); navigate('/login', { replace: true }); });
  }, [navigate, token]);

  useEffect(() => {
    if (!ready) return;
    const t = window.setInterval(() => setRemaining(v => v === null ? null : Math.max(0, v - 1000)), 1000);
    return () => window.clearInterval(t);
  }, [ready]);

  useEffect(() => {
    if (remaining === 0) { clearAdminToken(); navigate('/login', { replace: true }); }
  }, [remaining, navigate]);

  async function logout() {
    await fetch('/api/admin/auth/logout', { method: 'POST', headers: { Authorization: `Bearer ${token ?? ''}` } });
    clearAdminToken();
    navigate('/login', { replace: true });
  }

  if (!ready) return (
    <div style={{ minHeight:'100vh', display:'grid', placeItems:'center', background:'var(--bg)', color:'var(--muted)', fontFamily:'var(--font-sans)' }}>
      <div style={{ display:'flex', alignItems:'center', gap:12 }}>
        <svg width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="var(--brand)" strokeWidth="2">
          <circle cx="10" cy="10" r="8" strokeDasharray="40" strokeDashoffset="20" style={{ animation:'spin .8s linear infinite', transformOrigin:'center' }}/>
        </svg>
        Verifying session…
      </div>
    </div>
  );

  const mins = remaining !== null ? Math.floor(remaining / 60000) : 0;
  const secs = remaining !== null ? Math.floor((remaining % 60000) / 1000) : 0;
  const expiringSoon = remaining !== null && remaining < 300_000;

  return (
    <div className="console-layout">
      {/* Sidebar */}
      <aside className="console-sidebar">
        {/* Brand */}
        <div style={{ padding:'20px 20px 16px', borderBottom:'1px solid var(--border-2)' }}>
          <div style={{ display:'flex', alignItems:'center', gap:10 }}>
            <div style={{
              width:36, height:36, borderRadius:10,
              background:'linear-gradient(135deg, var(--brand) 0%, var(--brand-dark) 100%)',
              display:'flex', alignItems:'center', justifyContent:'center',
              boxShadow:'0 4px 12px rgba(97,57,245,.4)', flexShrink:0,
            }}>
              <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round">
                <path d="M10 2L4 5v5c0 3.5 2.5 6.3 6 7 3.5-.7 6-3.5 6-7V5l-6-3z"/>
                <path d="M7 10l2 2 4-4"/>
              </svg>
            </div>
            <div>
              <div style={{ fontWeight:700, fontSize:15, letterSpacing:'-0.02em', color:'var(--text)' }}>SecureAuth</div>
              <div style={{ fontSize:11, color:'var(--muted)', marginTop:1 }}>Admin Console</div>
            </div>
          </div>
        </div>

        {/* Nav */}
        <nav style={{ padding:'8px 0', flex:1, overflowY:'auto' }}>
          {nav.map(({ to, Icon, label }) => (
            <NavLink key={to} to={to}
              style={({ isActive }) => ({
                display:'flex', alignItems:'center', gap:10,
                padding:'9px 20px', textDecoration:'none',
                fontSize:13, fontWeight: isActive ? 600 : 400,
                color: isActive ? 'var(--brand)' : 'var(--muted)',
                background: isActive ? 'var(--brand-light)' : 'transparent',
                borderLeft: `3px solid ${isActive ? 'var(--brand)' : 'transparent'}`,
                transition:'all var(--transition)',
              })}>
              <Icon size={16} />
              {label}
            </NavLink>
          ))}
        </nav>

        {/* Footer */}
        <div style={{ padding:'12px 20px', borderTop:'1px solid var(--border-2)' }}>
          {/* Admin name */}
          <div style={{ fontSize:12, fontWeight:600, color:'var(--text-2)', marginBottom:4, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>
            {adminName}
          </div>
          {/* Session timer */}
          <div style={{ fontSize:11, color: expiringSoon ? 'var(--warning)' : 'var(--muted)', marginBottom:8 }}>
            Session: <strong style={{ color: expiringSoon ? 'var(--warning)' : 'var(--text)' }}>
              {mins}m {secs}s
            </strong>
          </div>
          <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between' }}>
            <ThemeBtn />
            <button onClick={logout} style={{
              display:'flex', alignItems:'center', gap:5,
              padding:'5px 8px', border:'none', background:'transparent',
              cursor:'pointer', color:'var(--muted)', fontSize:11, fontWeight:500,
            }}>
              <IconLogOut size={13} /> Sign out
            </button>
          </div>
        </div>
      </aside>

      {/* Main */}
      <main className="console-main">
        <Outlet />
      </main>
    </div>
  );
}
