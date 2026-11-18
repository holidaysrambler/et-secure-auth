/**
 * Unlock screen shown after a password step on every lock/sleep/restart.
 * Accepts either the short superadmin approval code (online) or a
 * superadmin-issued offline approval JWT verified locally with a pinned key.
 */
import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AuthCard, FieldInput, PrimaryButton, ErrorMsg, SuccessMsg, s } from '../components/AuthCard.js';
import { apiUrl } from '../lib/connection.js';
import { getDeviceId, clearLocked } from '../lib/lock.js';
import { verifyOfflineUnlockToken } from '../lib/offlineUnlock.js';
import { appHref, destinationFor, roleFrom } from '../lib/routing.js';

export function UnlockPage() {
  const [params] = useSearchParams();
  const requestId = params.get('requestId') ?? '';
  const interactionUid = params.get('interaction_uid') ?? '';
  const [status, setStatus] = useState('pending');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const done = useRef(false);

  useEffect(() => {
    if (!requestId) return;
    let cancelled = false;
    const poll = async () => {
      try {
        const res = await fetch(apiUrl(`/api/experience/unlock/status?requestId=${encodeURIComponent(requestId)}`), {
          cache: 'no-store', signal: AbortSignal.timeout(6000),
        });
        if (res.ok && !cancelled) {
          const d = await res.json() as { status?: string };
          setStatus(d.status ?? 'unknown');
        }
      } catch { /* offline — the code field still works with an offline JWT */ }
    };
    void poll();
    const t = setInterval(() => void poll(), 4000);
    return () => { cancelled = true; clearInterval(t); };
  }, [requestId]);

  const finish = async () => {
    clearLocked();
    let roles: string[] = [];
    try {
      const res = await fetch(apiUrl('/api/experience/sign-in/consent'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        credentials: 'include', body: JSON.stringify({ interactionUid }),
      });
      if (res.ok) {
        const d = await res.json() as { role_names?: string[] };
        roles = d.role_names ?? [];
        if (roles.length) localStorage.setItem('sa_roles', JSON.stringify(roles));
      }
    } catch { /* offline — use stored roles */ }
    if (!roles.length) {
      try { roles = JSON.parse(localStorage.getItem('sa_roles') ?? '[]') as string[]; } catch { roles = []; }
    }
    window.location.href = appHref(destinationFor(roleFrom(roles)));
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const value = code.trim();
    if (!value) { setError('Enter the approval code.'); return; }
    if (done.current) return;
    setBusy(true); setError(''); setMessage('');
    try {
      if (value.includes('.')) {
        // Offline JWT — verify locally with the pinned public key.
        let userId = '';
        try {
          const r = await fetch(apiUrl(`/api/experience/sign-in/status/${encodeURIComponent(interactionUid)}`));
          if (r.ok) userId = ((await r.json()) as { userId?: string }).userId ?? '';
        } catch { /* offline */ }
        if (!userId) userId = localStorage.getItem('sa_offline_user_id') ?? '';
        const jti = await verifyOfflineUnlockToken(value, getDeviceId(), userId);
        if (!jti) { setError('Invalid, expired, or already-used offline approval code.'); return; }
        // Best-effort server sync when connectivity returns.
        void fetch(apiUrl('/api/experience/unlock/redeem-offline'), {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: value, deviceId: getDeviceId(), interactionUid }),
        }).catch(() => {});
      } else {
        const res = await fetch(apiUrl('/api/experience/unlock/redeem'), {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ requestId, code: value }),
        });
        const d = await res.json() as { success?: boolean; error?: string };
        if (!res.ok || !d.success) {
          setError(d.error === 'too_many_attempts'
            ? 'Too many attempts. Ask for a new approval.'
            : 'That code is invalid or has expired.');
          return;
        }
      }
      done.current = true;
      setMessage('Approved — unlocking…');
      await finish();
    } catch {
      setError('Could not verify the code. Check your connection.');
    } finally { setBusy(false); }
  };

  return (
    <AuthCard>
      <h1 style={s.title}>Unlock device</h1>
      <p style={s.subtitle}>Password accepted. A fresh approval is required.</p>
      <ErrorMsg msg={error} />
      <SuccessMsg msg={message} />
      <div style={{
        background: status === 'approved' ? '#eaf7ee' : '#eef2ff',
        border: `1px solid ${status === 'approved' ? '#b7e4c4' : '#dbe2ff'}`,
        borderRadius: 10, padding: 12, fontSize: 13, marginBottom: 16,
      }}>
        {status === 'approved'
          ? 'Approved — enter the code your administrator gave you.'
          : 'Waiting for a superadmin or admin to approve this unlock from a different device and network…'}
      </div>
      <form onSubmit={submit}>
        <FieldInput
          label="Approval code" id="code" type="text"
          value={code} onChange={setCode}
          placeholder="One-time code" autoComplete="one-time-code"
        />
        <PrimaryButton loading={busy}>Unlock</PrimaryButton>
      </form>
      <p style={{ fontSize: 12, color: 'var(--muted)', marginTop: 12 }}>
        A new approval is needed every time this device locks, sleeps or restarts.
        Offline approval codes issued in advance are also accepted.
      </p>
    </AuthCard>
  );
}
