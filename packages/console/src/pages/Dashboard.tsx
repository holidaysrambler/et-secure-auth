import React, { useEffect, useState } from 'react';

interface Stats { users?: number; applications?: number; organizations?: number; roles?: number }

const API = '/api';

export function DashboardPage() {
  const [stats, setStats]   = useState<Stats>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = localStorage.getItem('sa_admin_token') ?? '';
    const headers = { Authorization: `Bearer ${token}` };

    Promise.all([
      fetch(`${API}/users?pageSize=1`, { headers }).then((r) => r.json()),
      fetch(`${API}/applications`,     { headers }).then((r) => r.json()),
      fetch(`${API}/organizations`,    { headers }).then((r) => r.json()),
      fetch(`${API}/roles`,            { headers }).then((r) => r.json()),
    ]).then(([u, a, o, r]) => {
      setStats({
        users:         (u as { total?: number }).total ?? 0,
        applications:  ((a as { applications?: unknown[] }).applications ?? []).length,
        organizations: ((o as { organizations?: unknown[] }).organizations ?? []).length,
        roles:         ((r as { roles?: unknown[] }).roles ?? []).length,
      });
    }).catch(() => setError('We could not load the latest workspace counts. Refresh to try again.')).finally(() => setLoading(false));
  }, []);

  const tiles = [
    { label: 'Total Users',      value: stats.users,         icon: 'US', color: '#6139F5' },
    { label: 'Applications',     value: stats.applications,  icon: 'AP', color: '#0071e3' },
    { label: 'Organizations',    value: stats.organizations, icon: 'OR', color: '#1e8e3e' },
    { label: 'Roles',            value: stats.roles,         icon: 'RL', color: '#f59f00' },
  ];

  return (
    <div style={{ padding: 32 }}>
      <h1 style={{ fontSize: 24, fontWeight: 700, marginBottom: 8 }}>Dashboard</h1>
      <p style={{ color: '#6e6e73', marginBottom: 32 }}>Overview of your SecureAuth instance</p>

      {loading ? (
        <p style={{ color: '#6e6e73' }}>Loading…</p>
      ) : error ? (
        <div role="alert" style={{ padding: 16, background: '#fce8e6', border: '1px solid #f5c6c2', borderRadius: 10, color: '#b3261e' }}>{error}</div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 16 }}>
          {tiles.map(({ label, value, icon, color }) => (
            <div key={label} style={{
              background: '#fff', borderRadius: 12, padding: '20px 24px',
              boxShadow: '0 2px 12px rgba(0,0,0,.06)',
              borderTop: `3px solid ${color}`,
            }}>
              <div aria-hidden="true" style={{ fontSize: 12, letterSpacing: 1, fontWeight: 800, color, marginBottom: 12 }}>{icon}</div>
              <div style={{ fontSize: 32, fontWeight: 700 }}>{value ?? '—'}</div>
              <div style={{ fontSize: 13, color: '#6e6e73', marginTop: 4 }}>{label}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
