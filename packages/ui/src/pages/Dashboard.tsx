/**
 * SecureAuth post-authentication landing for all three surfaces.
 * Mounted at /dashboard (user), /admin and /superadmin so each role gets its
 * own URL and panel set after MFA completes.
 */
import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { AuthCard, PrimaryButton, SecondaryButton, s } from '../components/AuthCard.js';
import { roleFrom, destinationFor, type Role } from '../lib/routing.js';

const linkBtn: React.CSSProperties = {
  display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
  padding: '9px 14px', borderRadius: 8, textDecoration: 'none', fontSize: 13,
  fontWeight: 600, border: '1px solid var(--border, #e5e7eb)',
  background: 'var(--surface, #fff)', color: 'var(--text, #111827)',
};

function roleForPath(pathname: string): Role {
  if (pathname.startsWith('/superadmin')) return 'superadmin';
  if (pathname.startsWith('/admin')) return 'admin';
  return 'user';
}

const PANELS: Record<Role, { title: string; body: string }[]> = {
  user: [
    { title: 'Account', body: 'Your signed-in identity, enrolled MFA methods and active sessions.' },
    { title: 'Security', body: 'Add or change a passkey, authenticator app or backup codes.' },
    { title: 'Devices', body: 'Review and approve devices requesting access to your account.' },
  ],
  admin: [
    { title: 'Users', body: 'Manage identities, roles and account status across organizations.' },
    { title: 'Sessions', body: 'Inspect and revoke active sessions and pending device approvals.' },
    { title: 'Audit log', body: 'Review authentication events and administrative changes.' },
  ],
  superadmin: [
    { title: 'Admin console', body: 'Full OIDC, RBAC, MFA policy and organization management.' },
    { title: 'Roles & policies', body: 'Define roles, sign-in experience and MFA requirements.' },
    { title: 'System', body: 'Applications, signing keys, integrations and audit trail.' },
  ],
};

const RANK: Record<Role, number> = { user: 0, admin: 1, superadmin: 2 };

function storedRoles(): string[] {
  try { return JSON.parse(localStorage.getItem('sa_roles') ?? '[]') as string[]; }
  catch { return []; }
}

export function DashboardPage() {
  const navigate = useNavigate();
  const requested = roleForPath(window.location.pathname);
  const role = roleFrom(storedRoles());
  const panels = PANELS[role];
  const canConsole = role !== 'user';

  useEffect(() => {
    if (RANK[requested] > RANK[role]) navigate(destinationFor(role), { replace: true });
  }, [requested, role, navigate]);

  const signOut = () => {
    for (const key of ['sa_admin_token', 'sa_backup_code_hash', 'sa_offline_auth_method']) {
      localStorage.removeItem(key);
    }
    navigate('/sign-in');
  };

  return (
    <AuthCard>
      <h1 style={s.title}>{`${role.charAt(0).toUpperCase()}${role.slice(1)} workspace`}</h1>
      <p style={s.subtitle}>Protected identity access — signed in successfully</p>
      <div style={{ display: 'grid', gap: 12, margin: '16px 0' }}>
        {panels.map((panel) => (
          <div key={panel.title} style={{
            border: '1px solid var(--border, #e5e7eb)', borderRadius: 12, padding: 14,
            background: 'var(--surface, #fff)',
          }}>
            <div style={{ fontWeight: 600, marginBottom: 4 }}>{panel.title}</div>
            <div style={{ fontSize: 13, opacity: 0.75 }}>{panel.body}</div>
          </div>
        ))}
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {canConsole && (
          <PrimaryButton onClick={() => { window.location.href = '/console/'; }}>
            Open admin console
          </PrimaryButton>
        )}
        {role === 'user' && (
          <PrimaryButton onClick={() => navigate('/mfa/enroll')}>Manage MFA</PrimaryButton>
        )}
        <SecondaryButton onClick={signOut}>Sign out</SecondaryButton>
      </div>
      <div style={{ marginTop: 16, borderTop: '1px solid var(--border, #e5e7eb)', paddingTop: 12 }}>
        <div style={{ fontWeight: 600, marginBottom: 8 }}>Get started</div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <a href="/downloads/SecureAuth-Setup.exe" style={linkBtn}>Download for Windows (.exe)</a>
          <a href="/downloads/SecureAuth.apk" style={linkBtn}>Download for Android (.apk)</a>
          <a href="/app/" style={linkBtn}>Open the app</a>
          {canConsole && (
            <a href="/console/invites" style={linkBtn}>Invite a user</a>
          )}
          <a href={canConsole ? '/console/pending-devices' : '/app/device-approval'} style={linkBtn}>
            {canConsole ? 'Unlock devices' : 'My device approvals'}
          </a>
        </div>
      </div>
    </AuthCard>
  );
}
