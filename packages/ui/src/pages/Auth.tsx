/**
 * Hosted device-activation pages.
 *
 * /auth?setup=<TOKEN>          — shown in the browser when a native app first
 *                                launches. Registers the token and sends the
 *                                person through the normal sign-in flow with
 *                                a redirect back to the claim callback.
 * /auth/claim?setup=...&interaction_uid=...
 *                              — claims the setup token using the completed,
 *                                authenticated sign-in session.
 */
import React, { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AuthCard, s } from '../components/AuthCard.js';
import { apiUrl } from '../lib/connection.js';
import { registerSetupToken, markLocallyClaimed } from '../lib/setup.js';

export function AuthPage() {
  const [params] = useSearchParams();
  const setup = params.get('setup') ?? '';
  const [ready, setReady] = useState(false);
  const [interactionUid] = useState(() => crypto.randomUUID());

  useEffect(() => {
    if (!setup) return;
    void registerSetupToken(setup, 'Hosted activation page').finally(() => setReady(true));
  }, [setup]);

  if (!setup || !/^[A-Za-z0-9_-]{32,128}$/.test(setup)) {
    return (
      <AuthCard>
        <h1 style={s.title}>Device activation</h1>
        <p style={s.subtitle}>This link is missing or invalid.</p>
        <p style={{ fontSize: 13, color: 'var(--muted)' }}>
          Open this page from the SecureAuth desktop or mobile app so it can generate a
          valid activation link.
        </p>
      </AuthCard>
    );
  }

  const callback = `/auth/claim?setup=${encodeURIComponent(setup)}&interaction_uid=${encodeURIComponent(interactionUid)}`;
  const signInHref = `/sign-in?interaction_uid=${encodeURIComponent(interactionUid)}&redirect_uri=${encodeURIComponent(callback)}`;

  return (
    <AuthCard>
      <h1 style={s.title}>Activate this device</h1>
      <p style={s.subtitle}>Sign in to bind this install to your account.</p>
      <div style={{
        background: '#eef2ff', border: '1px solid #dbe2ff', borderRadius: 10,
        padding: 12, fontSize: 13, marginBottom: 16,
      }}>
        A SecureAuth app on this device is waiting for activation. Continue below to
        sign in; when you are done, the app unlocks automatically.
      </div>
      <Link to={signInHref} style={{
        display: 'block', textAlign: 'center', padding: '11px 16px', borderRadius: 9,
        background: '#6139F5', color: '#fff', textDecoration: 'none', fontWeight: 700,
      }}>
        {ready ? 'Sign in to activate' : 'Preparing…'}
      </Link>
      <p style={{ fontSize: 12, color: 'var(--muted)', marginTop: 14 }}>
        Do not share this browser URL — it contains a one-time device token.
      </p>
    </AuthCard>
  );
}

export function ClaimPage() {
  const [params] = useSearchParams();
  const setup = params.get('setup') ?? '';
  const interactionUid = params.get('interaction_uid') ?? '';
  const [state, setState] = useState<'working' | 'ok' | 'error'>('working');
  const [message, setMessage] = useState('');
  const ran = useRef(false);

  useEffect(() => {
    if (ran.current) return; // React StrictMode double-invoke guard
    ran.current = true;
    (async () => {
      if (!setup || !interactionUid) {
        setState('error'); setMessage('Missing activation parameters.'); return;
      }
      try {
        const res = await fetch(apiUrl('/api/experience/device/claim'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ setupToken: setup, interactionUid }),
        });
        const data = await res.json() as { success?: boolean; error?: string };
        if (!res.ok || !data.success) {
          setState('error');
          setMessage(data.error === 'authentication_required'
            ? 'The sign-in session expired. Please sign in again from the activation page.'
            : 'This activation link is invalid or has expired.');
          return;
        }
        markLocallyClaimed();
        setState('ok');
      } catch {
        setState('error'); setMessage('Could not reach the server. Check your connection.');
      }
    })();
  }, [setup, interactionUid]);

  return (
    <AuthCard>
      <h1 style={s.title}>{state === 'ok' ? 'Device activated' : 'Activating device…'}</h1>
      <p style={s.subtitle}>
        {state === 'ok'
          ? 'You can close this window and return to the app.'
          : (state === 'working' ? 'Finishing sign-in…' : 'Activation failed')}
      </p>
      {state === 'error' && (
        <div style={{ background: '#fff1f0', border: '1px solid #ffccc7', borderRadius: 8,
                      padding: 12, fontSize: 13, color: '#a8071a' }}>
          {message}
        </div>
      )}
      {state === 'ok' && (
        <div style={{ background: '#eaf7ee', border: '1px solid #b7e4c4', borderRadius: 8,
                      padding: 12, fontSize: 13, color: '#1b6b36' }}>
          The install is now bound to your account. The app will unlock shortly.
        </div>
      )}
    </AuthCard>
  );
}
