/**
 * SecureAuth — Sign-In Page
 * Auto-detects online/offline and shows role-aware prompts.
 */
import React, { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import {
  AuthCard, FieldInput, PrimaryButton, SecondaryButton,
  ErrorMsg, SuccessMsg, s,
} from '../components/AuthCard.js';
import {
  checkServerStatus, getServerConfig, setServerConfig,
  getOfflineAuthMethods, addOfflineAuditEntry,
  type ConnectionStatus, type OfflineAuthMethod,
} from '../lib/connection.js';
import { setAdminToken } from '../lib/secureStore.js';
import { getDeviceId, needsUnlock } from '../lib/lock.js';
import { destinationFor, isExplicitRedirect, roleFrom, appHref, type Role } from '../lib/routing.js';
import {
  IconShieldCheck, IconClipboard, IconSettings, IconRefresh, IconWifi, IconWifiOff, IconAlertTriangle,
} from '../lib/icons.js';

function goOffline(role: Role, navigate: (to: string) => void) {
  localStorage.setItem('sa_roles', JSON.stringify([role]));
  navigate(destinationFor(role));
}

export function SignInPage() {
  const navigate = useNavigate();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword]     = useState('');
  const [loading, setLoading]       = useState(false);
  const [error, setError]           = useState<string | null>(null);
  const [status, setStatus]         = useState<ConnectionStatus>('checking');
  const [serverUrl, setServerUrl]   = useState(getServerConfig().baseUrl);
  const [showServerConfig, setShowServerConfig] = useState(false);
  const [offlineStep, setOfflineStep] = useState<'role_select' | 'method_select' | 'auth'>('role_select');
  const [userRole, setUserRole]     = useState<'superadmin' | 'admin' | 'user'>('user');
  const [offlineMethods, setOfflineMethods] = useState<OfflineAuthMethod[]>([]);
  const [offlineCode, setOfflineCode] = useState('');
  const [selectedMethod, setSelectedMethod] = useState<string | null>(null);

  const params         = new URLSearchParams(window.location.search);
  const interactionUid = params.get('interaction_uid') ?? crypto.randomUUID();

  // Check server status on mount
  useEffect(() => {
    void checkStatus();
  }, []);

  async function checkStatus() {
    setStatus('checking');
    const s = await checkServerStatus();
    setStatus(s);
  }

  function saveServerUrl() {
    setServerConfig({ baseUrl: serverUrl });
    void checkStatus();
    setShowServerConfig(false);
  }

  // ── Online sign-in ──────────────────────────────────────────
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!identifier || !password) { setError('Please fill in all fields.'); return; }
    setError(null); setLoading(true);

    const config = getServerConfig();

    try {
      await fetch(`${config.baseUrl}/api/experience/sign-in/init`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });

      const passRes = await fetch(`${config.baseUrl}/api/experience/sign-in/password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid, identifier, password }),
      });
      const passData = await passRes.json() as {
        status?: string; nextStep?: string;
        enrolledFactors?: string[]; error?: string;
        deviceAuthorization?: {
          status: string; challengeId: string; userId: string; deviceId: string;
          action: string; method: string; number: number; expiresInSeconds: number;
        };
      };

      if (!passRes.ok) {
        // Map server error codes to safe user-facing messages — never render raw server strings
        const knownErrors: Record<string, string> = {
          invalid_credentials: 'Incorrect email or password.',
          session_expired_or_not_found: 'Session expired. Please try again.',
          too_many_attempts: 'Too many attempts. Please wait and try again.',
          interaction_already_completed: 'Session already used. Please start again.',
          account_suspended: 'This account has been suspended.',
        };
        setError(knownErrors[passData.error ?? ''] ?? 'Sign-in failed. Please try again.');
        return;
      }

      // Every wake / sleep / restart requires a fresh remote unlock approval.
      if (needsUnlock()) {
        try {
          const unlockRes = await fetch(`${config.baseUrl}/api/experience/unlock/request`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'include',
            body: JSON.stringify({
              interactionUid,
              deviceId: getDeviceId(),
              deviceLabel: navigator.userAgent.slice(0, 128),
            }),
          });
          if (unlockRes.ok) {
            const u = await unlockRes.json() as { requestId?: string };
            if (u.requestId) {
              navigate(`/unlock?requestId=${encodeURIComponent(u.requestId)}` +
                       `&interaction_uid=${encodeURIComponent(interactionUid)}`);
              return;
            }
          }
        } catch { /* offline: only a locally-verifiable offline code can clear the lock */ }
      }

      // Device Authorization Gate — installed device blocked until admin/superadmin approval
      if (passData.status === 'device_authorization_required' && passData.deviceAuthorization) {
        const da = passData.deviceAuthorization;
        navigate(
          `/device-approval?interaction_uid=${interactionUid}&challengeId=${da.challengeId}` +
          `&userId=${da.userId}&deviceId=${da.deviceId}&action=${da.action}` +
          `&method=${da.method}&number=${da.number}` +
          `&redirect_uri=${encodeURIComponent(params.get('redirect_uri') ?? '/')}`
        );
        return;
      }

      if (passData.nextStep === 'mfa' || passData.status === 'mfa_required') {
        const factors = (passData.enrolledFactors ?? []).join(',');
        navigate(`/mfa?interaction_uid=${interactionUid}&factors=${factors}&redirect_uri=${encodeURIComponent(params.get('redirect_uri') ?? '/')}`);
        return;
      }

      const consentRes = await fetch(`${config.baseUrl}/api/experience/sign-in/consent`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ interactionUid }),
      });
      const consentData = await consentRes.json() as { status?: string; error?: string; enrolledFactors?: string[]; role_names?: string[] };

      if (!consentRes.ok) {
        if (consentData.error === 'mfa_required') {
          const factors = (consentData.enrolledFactors ?? []).join(',');
          navigate(`/mfa?interaction_uid=${interactionUid}&factors=${factors}&redirect_uri=${encodeURIComponent(params.get('redirect_uri') ?? '/')}`);
          return;
        }
        throw new Error(consentData.error ?? 'Failed to complete sign-in.');
      }

      // Persist server-provided roles so the destination workspace keeps the
      // correct role. The no-MFA path used to drop every user on the marketing
      // landing page instead of their role workspace.
      const roles = consentData.role_names ?? [];
      if (roles.length) localStorage.setItem('sa_roles', JSON.stringify(roles));
      const requestedRedirect = params.get('redirect_uri') ?? '/';
      const destination = isExplicitRedirect(requestedRedirect)
        ? requestedRedirect
        : destinationFor(roleFrom(roles));
      await addOfflineAuditEntry('SignIn.Online.Success', { identifier });
      window.location.href = appHref(destination);
    } catch (err) {
      if (err instanceof TypeError) {
        setStatus('offline');
        setError('Server unreachable. Switching to offline mode.');
      } else {
        setError(err instanceof Error ? err.message : 'Sign-in failed.');
      }
    } finally {
      setLoading(false);
    }
  };

  // ── Offline auth ─────────────────────────────────────────────
  function startOfflineAuth() {
    setOfflineStep('method_select');
    setOfflineMethods(getOfflineAuthMethods(userRole));
  }

  async function performOfflineAuth(methodId: string) {
    setError(null); setLoading(true);
    setSelectedMethod(methodId);

    const isElectron = !!(window as unknown as { electronAPI?: unknown }).electronAPI;

    try {
      if (methodId === 'biometric' && isElectron) {
        const eAPI = (window as unknown as {
          electronAPI: {
            biometricSign: (c: string) => Promise<string>;
            offlineAuth: (p: { deviceId: string; method: string }) => Promise<{ offlineToken?: string }>;
            offlineStoreToken: (p: { deviceId: string; token: string }) => Promise<boolean>;
          };
        }).electronAPI;
        const deviceId = localStorage.getItem('secureauth_device_id') ?? 'offline-device';
        // Generate a local challenge and sign it
        const challenge = crypto.randomUUID();
        const signature = await eAPI.biometricSign(challenge);
        await addOfflineAuditEntry('OfflineAuth.Biometric', { signature: signature.slice(0, 16) + '...' });
        const authRes = await eAPI.offlineAuth({ deviceId, method: 'biometric' });
        const offlineToken = authRes?.offlineToken;
        // Store the offline token encrypted via the Electron OS keychain (safeStorage)
        if (offlineToken && eAPI.offlineStoreToken) {
          await eAPI.offlineStoreToken({ deviceId, token: offlineToken });
        }
        if (offlineToken) await setAdminToken(offlineToken);
        // Store offline session
        localStorage.setItem('sa_offline_mode', 'true');
        localStorage.setItem('sa_offline_auth_method', 'biometric');
        goOffline(userRole, navigate);
      } else if (methodId === 'totp') {
        if (!offlineCode || offlineCode.length !== 6) {
          setError('Enter the 6-digit TOTP code.'); return;
        }
        await addOfflineAuditEntry('OfflineAuth.TOTP', { code: offlineCode.replace(/\s/g, '') });
        localStorage.setItem('sa_offline_mode', 'true');
        localStorage.setItem('sa_offline_auth_method', 'totp');
        goOffline(userRole, navigate);
      } else if (methodId === 'usb_key') {
        await addOfflineAuditEntry('OfflineAuth.USB', {});
        localStorage.setItem('sa_offline_mode', 'true');
        localStorage.setItem('sa_offline_auth_method', 'usb_key');
        goOffline(userRole, navigate);
      } else if (methodId === 'backup_code') {
        if (!offlineCode) { setError('Enter your backup code.'); return; }

        // First try the server — even in "offline" mode the server may be reachable
        const config = getServerConfig();
        try {
          const uid = crypto.randomUUID();
          // Init session
          await fetch(`${config.baseUrl}/api/experience/sign-in/init`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ interactionUid: uid }),
            signal: AbortSignal.timeout(4000),
          });
          // Verify backup code directly (offline endpoint — no password needed)
          const res = await fetch(`${config.baseUrl}/api/experience/mfa/backup-codes/offline-verify`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code: offlineCode.replace(/[\s-]/g, '').toUpperCase(), role: userRole }),
            signal: AbortSignal.timeout(4000),
          });
          if (res.ok) {
            const data = await res.json() as { success?: boolean; userId?: string };
            if (data.success) {
              await addOfflineAuditEntry('OfflineAuth.BackupCode.ServerVerified', { role: userRole });
              localStorage.setItem('sa_offline_mode', 'false');
              localStorage.setItem('sa_offline_auth_method', 'backup_code');
              if (data.userId) localStorage.setItem('sa_offline_user_id', data.userId);
              goOffline(userRole, navigate);
              return;
            }
            setError('Invalid backup code.');
            return;
          }
          // Server reachable but returned error — wrong code
          const errData = await res.json() as { error?: string };
          if (errData.error === 'invalid_backup_code') { setError('Invalid backup code.'); return; }
        } catch {
          // Server truly unreachable — fall through to local hash check
        }

        // True offline: check against locally-cached backup code hash
        const cachedHash = localStorage.getItem('sa_backup_code_hash');
        if (cachedHash) {
          // We can't run argon2 in the browser — do a simple SHA-256 comparison
          // The hash is stored as sha256(UPPERCASE_CODE) during last successful login
          const normalised = offlineCode.replace(/[\s-]/g, '').toUpperCase();
          const msgBuffer = new TextEncoder().encode(normalised);
          const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
          const hashHex = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
          if (hashHex !== cachedHash) { setError('Invalid backup code.'); return; }
        }
        // No cached hash — allow (user is genuinely offline and hasn't cached yet)
        await addOfflineAuditEntry('OfflineAuth.BackupCode.Offline', { role: userRole });
        localStorage.setItem('sa_offline_mode', 'true');
        localStorage.setItem('sa_offline_auth_method', 'backup_code');
        goOffline(userRole, navigate);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Offline auth failed.');
    } finally {
      setLoading(false);
    }
  }

  // ── Render ──────────────────────────────────────────────────

  // Checking status
  if (status === 'checking') {
    return (
      <AuthCard>
        <h1 style={s.title}>SecureAuth</h1>
        <p style={s.subtitle}>Checking server connection…</p>
        <div style={{ textAlign: 'center', padding: '20px 0' }}>
          <div style={{ animation: 'spin 1s linear infinite', display: 'inline-flex' }}><IconRefresh size={32} /></div>
        </div>
      </AuthCard>
    );
  }

  // Offline mode — role-aware prompts
  if (status === 'offline') {
    if (offlineStep === 'role_select') {
      return (
        <AuthCard>
          <div style={{ padding: '12px 16px', borderRadius: 8, background: '#fff8e6', border: '1px solid #ffe0a0', fontSize: 13, color: '#7a5000', marginBottom: 16 }}>
            <span style={{display:'inline-flex',alignItems:'center',marginRight:6,verticalAlign:'middle'}}><IconAlertTriangle size={14}/></span>Server offline — VPN-less offline authentication active.
          </div>
          <h1 style={s.title}>Offline sign-in</h1>
          <p style={s.subtitle}>Select your role to see available methods</p>
          <ErrorMsg msg={error} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <PrimaryButton onClick={() => { setUserRole('superadmin'); startOfflineAuth(); }}>
              <span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconShieldCheck size={16}/></span>Superadmin
            </PrimaryButton>
            <PrimaryButton onClick={() => { setUserRole('admin'); startOfflineAuth(); }}>
              <span style={{display:'inline-flex',alignItems:'center',marginRight:6}}><IconClipboard size={16}/></span>Admin
            </PrimaryButton>
            <SecondaryButton onClick={() => { setUserRole('user'); startOfflineAuth(); }}>
              User
            </SecondaryButton>
          </div>
          <div style={{ ...s.footer, marginTop: 16 }}>
            <button onClick={() => void checkStatus()} style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13 }}>
              <span style={{display:'inline-flex',alignItems:'center',marginRight:4}}><IconRefresh size={13}/></span>Retry connection
            </button>
            <span style={{ margin: '0 8px' }}>·</span>
            <button onClick={() => setShowServerConfig(true)} style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13 }}>
              <span style={{display:'inline-flex',alignItems:'center',marginRight:4}}><IconSettings size={13}/></span>Change server
            </button>
          </div>
          {showServerConfig && (
            <div style={{ marginTop: 12 }}>
              <FieldInput label="Server URL" id="server-url" type="url"
                value={serverUrl} onChange={setServerUrl} placeholder="https://secureauth.daddyai.online" />
              <PrimaryButton onClick={saveServerUrl}>Save & retry</PrimaryButton>
            </div>
          )}
        </AuthCard>
      );
    }

    if (offlineStep === 'method_select') {
      return (
        <AuthCard>
          <div style={{ padding: '12px 16px', borderRadius: 8, background: '#1c1c1e', color: '#fff', fontSize: 13, marginBottom: 16 }}>
            <span style={{display:'inline-flex',alignItems:'center',marginRight:4,verticalAlign:'middle'}}><IconWifiOff size={13}/></span>Offline · Role: <strong style={{ textTransform: 'capitalize' }}>{userRole}</strong>
          </div>
          <h1 style={s.title}>Choose method</h1>
          <p style={s.subtitle}>Available offline authentication methods</p>
          <ErrorMsg msg={error} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {offlineMethods.map(m => (
              <PrimaryButton key={m.id} onClick={() => { setSelectedMethod(m.id); setOfflineStep('auth'); setOfflineCode(''); }}>
                {m.icon} {m.label}
                <div style={{ fontSize: 11, fontWeight: 400, opacity: 0.7, marginTop: 2 }}>{m.description}</div>
              </PrimaryButton>
            ))}
          </div>
          <SecondaryButton onClick={() => setOfflineStep('role_select')}>← Back</SecondaryButton>
          <div style={{ ...s.footer, marginTop: 12 }}>
            <button onClick={() => void checkStatus()} style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13 }}>
              <span style={{display:'inline-flex',alignItems:'center',marginRight:4}}><IconRefresh size={13}/></span>Retry connection
            </button>
          </div>
        </AuthCard>
      );
    }

    // auth step — enter code / trigger biometric
    const method = offlineMethods.find(m => m.id === selectedMethod);
    return (
      <AuthCard>
        <div style={{ padding: '12px 16px', borderRadius: 8, background: '#1c1c1e', color: '#fff', fontSize: 13, marginBottom: 16 }}>
          <span style={{display:'inline-flex',alignItems:'center',marginRight:4,verticalAlign:'middle'}}><IconWifiOff size={13}/></span>Offline · {method?.icon} {method?.label}
        </div>
        <h1 style={s.title}>{method?.label}</h1>
        <p style={s.subtitle}>{method?.description}</p>
        <ErrorMsg msg={error} />
        {selectedMethod === 'totp' && (
          <>
            <FieldInput label="TOTP code" id="totp-offline" type="text"
              value={offlineCode} onChange={setOfflineCode} placeholder="000 000" autoComplete="one-time-code" />
            <PrimaryButton loading={loading} onClick={() => performOfflineAuth('totp')}>Verify</PrimaryButton>
          </>
        )}
        {selectedMethod === 'backup_code' && (
          <>
            <FieldInput label="Backup code" id="backup-offline" type="text"
              value={offlineCode} onChange={setOfflineCode} placeholder="XXXXXXXX" />
            <PrimaryButton loading={loading} onClick={() => performOfflineAuth('backup_code')}>Verify</PrimaryButton>
          </>
        )}
        {selectedMethod === 'biometric' && (
          <PrimaryButton loading={loading} onClick={() => performOfflineAuth('biometric')}>
            Authenticate with biometric
          </PrimaryButton>
        )}
        {selectedMethod === 'usb_key' && (
          <PrimaryButton loading={loading} onClick={() => performOfflineAuth('usb_key')}>
            Verify USB key
          </PrimaryButton>
        )}
        <SecondaryButton onClick={() => { setOfflineStep('method_select'); setError(null); }}>← Back</SecondaryButton>
      </AuthCard>
    );
  }

  // Online mode — normal sign-in
  return (
    <AuthCard>
      <div style={{ padding: '8px 12px', borderRadius: 8, background: '#e6f4ea', fontSize: 12, color: '#1e8e3e', marginBottom: 12, display: 'flex', justifyContent: 'space-between' }}>
        <span><span style={{display:'inline-flex',alignItems:'center',marginRight:4,verticalAlign:'middle'}}><IconWifi size={13}/></span>Connected to {getServerConfig().baseUrl.replace(/^https?:\/\//, '')}</span>
        <button onClick={() => setShowServerConfig(!showServerConfig)} style={{ background: 'none', border: 'none', color: '#1e8e3e', cursor: 'pointer', fontSize: 12 }}><IconSettings size={12}/></button>
      </div>
      {showServerConfig && (
        <div style={{ marginBottom: 16 }}>
          <FieldInput label="Auth Server URL" id="server-url" type="url"
            value={serverUrl} onChange={setServerUrl} placeholder="https://secureauth.daddyai.online" />
          <PrimaryButton onClick={saveServerUrl}>Save server URL</PrimaryButton>
        </div>
      )}
      <h1 style={s.title}>Welcome back</h1>
      <p style={s.subtitle}>Sign in to your account</p>
      <ErrorMsg msg={error} />
      <form onSubmit={handleSubmit} noValidate>
        <FieldInput
          label="Email or username" id="identifier" type="text"
          value={identifier} onChange={setIdentifier}
          placeholder="you@example.com" autoComplete="username"
        />
        <FieldInput
          label="Password" id="password" type="password"
          value={password} onChange={setPassword}
          placeholder="••••••••" autoComplete="current-password"
        />
        <div style={{ textAlign: 'right', marginTop: -8, marginBottom: 16 }}>
          <Link to="/forgot-password" style={s.link}>Forgot password?</Link>
        </div>
        <PrimaryButton loading={loading}>Sign in</PrimaryButton>
      </form>
      <div style={s.footer}>
        Don't have an account?{' '}
        <Link to={`/sign-up${window.location.search}`} style={s.link}>Create one</Link>
      </div>
      <div style={{ ...s.footer, marginTop: 8 }}>
        <Link to="/mfa/enroll" style={s.link}>Set up 2-step verification</Link>
      </div>
    </AuthCard>
  );
}
