/**
 * SecureAuth — Device Authorization Page
 *
 * Shown when a user device has been BLOCKED during sign-in and is waiting
 * for an admin / superadmin to get the fastest prompt to approve it.
 *
 * Online flow:
 *   1. User device signs in → server detects untrusted device → issues device approval
 *      challenge (push number / totp / email_otp) → responds `device_authorization_required`.
 *   2. Admin / superadmin approves via push (fastest — number matching, 2 min TTL),
 *      TOTP, or email OTP (see /api/sessions/device-approval*).
 *   3. This page polls the challenge; once `approved`, the user proceeds to MFA / consent.
 */
import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AuthCard, PrimaryButton, SecondaryButton, ErrorMsg, SuccessMsg, s,
} from '../components/AuthCard.js';
import { getServerConfig, authHeaders } from '../lib/connection.js';
import { IconShieldCheck, IconRefresh, IconAlertTriangle, IconCheckCircle } from '../lib/icons.js';

interface DeviceApprovalStatus {
  challengeId: string;
  userId: string;
  deviceId: string;
  action: string;
  status: 'pending' | 'approved' | 'denied';
  method: string | null;
  number: number | null;
  pushChannelSig?: string;
  expiresAt: string;
  createdAt: string;
  decidedAt: string | null;
}

export function DeviceApprovalPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const interactionUid = params.get('interaction_uid') ?? '';
  const challengeId   = params.get('challengeId') ?? '';
  const userId        = params.get('userId') ?? '';
  const deviceId      = params.get('deviceId') ?? '';
  const action        = params.get('action') ?? 'sign_in';
  const method        = params.get('method');
  const number        = params.get('number');
  const redirectUri   = params.get('redirect_uri') ?? '/';

  const [status, setStatus]   = useState<DeviceApprovalStatus | null>(null);
  const [channelSig, setChannelSig] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState<string | null>(null);
  const [done, setDone]       = useState(false);

  const poll = async (): Promise<DeviceApprovalStatus | null> => {
    const config = getServerConfig();
    const res = await fetch(`${config.baseUrl}/api/sessions/device-approval/${challengeId}`, {
      headers: { ...authHeaders(), 'X-Interaction-Uid': interactionUid, 'Content-Type': 'application/json' },
      credentials: 'include',
    });
    if (!res.ok) return null;
    const data = await res.json() as DeviceApprovalStatus;
    // Capture the HMAC channel signature so we can subscribe to our own /ws channel.
    if (data.pushChannelSig && !channelSig) setChannelSig(data.pushChannelSig);
    return data;
  };

  useEffect(() => {
    let cancelled = false;
    async function run() {
      setLoading(true);
      try {
        const s = await poll();
        if (cancelled) return;
        if (!s) { setError('Approval request expired or not found.'); setLoading(false); return; }
        setStatus(s);
        setLoading(false);
        if (s.status === 'approved') { setDone(true); }
        if (s.status === 'denied') { setError('This device was denied by the administrator.'); }
      } catch {
        if (!cancelled) { setError('Failed to check approval status.'); setLoading(false); }
      }
    }
    void run();
    const t = setInterval(async () => {
      const s = await poll();
      if (cancelled) return;
      if (!s) { setError('Approval request expired or not found.'); setLoading(false); return; }
      setStatus(s);
      if (s.status === 'approved') { setDone(true); clearInterval(t); }
      if (s.status === 'denied') { setError('This device was denied by the administrator.'); clearInterval(t); }
    }, 3000);
    return () => { cancelled = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [challengeId]);

  // Fast path: subscribe to our own device channel over WebSocket so an admin
  // decision reaches this device instantly (no 3s poll latency). Polling above
  // stays as the fallback when the socket can't connect (e.g. offline proxy).
  useEffect(() => {
    if (!channelSig || done || !deviceId || !challengeId) return;
    const config = getServerConfig();
    const base = config.baseUrl.replace(/^http/, 'ws');
    let ws: WebSocket | null = null;
    let closed = false;
    let retry: number | undefined;

    const connect = () => {
      try {
        ws = new WebSocket(
          `${base}/ws?deviceId=${encodeURIComponent(deviceId)}` +
          `&challengeId=${encodeURIComponent(challengeId)}&sig=${encodeURIComponent(channelSig)}`
        );
      } catch { return; }
      ws.onmessage = (ev) => {
        try {
          const frame = JSON.parse(String(ev.data)) as { type?: string; challengeId?: string; status?: string };
          if (frame.type === 'device_approval_resolved' && frame.challengeId === challengeId) {
            // Re-poll once to get the authoritative status + redirect state.
            void (async () => {
              const s = await poll();
              if (!s) return;
              setStatus(s);
              if (s.status === 'approved') setDone(true);
              else if (s.status === 'denied') setError('This device was denied by the administrator.');
            })();
          }
        } catch { /* ignore malformed frame */ }
      };
      ws.onclose = () => { if (!closed) retry = window.setTimeout(connect, 2000); };
      ws.onerror = () => { try { ws?.close(); } catch { /* ignore */ } };
    };
    connect();

    return () => {
      closed = true;
      if (retry) window.clearTimeout(retry);
      if (ws) { ws.onclose = null; ws.onerror = null; try { ws.close(); } catch { /* ignore */ } }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [channelSig, done, deviceId, challengeId]);

  if (done && status?.status === 'approved') {
    return (
      <AuthCard>
        <div style={{ textAlign: 'center', marginBottom: 8 }}>
          <IconCheckCircle size={40} color="var(--success)" />
        </div>
        <h1 style={s.title}>Device approved</h1>
        <p style={s.subtitle}>Your device was approved by the administrator. Completing sign-in…</p>
        <SuccessMsg msg="Device approved — proceeding to verification." />
        <div style={{ textAlign: 'center', padding: '20px 0' }}>
          <div style={{ animation: 'spin 1s linear infinite', display: 'inline-flex' }}><IconRefresh size={28} /></div>
        </div>
        <SecondaryButton onClick={() => navigate(`/mfa?interaction_uid=${interactionUid}&redirect_uri=${encodeURIComponent(redirectUri)}`)}>
          Continue now
        </SecondaryButton>
      </AuthCard>
    );
  }

  return (
    <AuthCard>
      <div style={{ textAlign: 'center', marginBottom: 8 }}>
        <IconShieldCheck size={40} color="var(--brand)" />
      </div>
      <h1 style={s.title}>Device authorization</h1>
      <p style={s.subtitle}>
        {status?.status === 'pending' ? 'Waiting for the administrator to approve this device.' : 'Checking approval status…'}
      </p>

      <ErrorMsg msg={error} />

      {status?.status === 'pending' && (
        <div style={{ textAlign: 'center', padding: '18px 0' }}>
          <div style={{ fontSize: 40, fontWeight: 800, letterSpacing: 8, color: 'var(--brand)', fontVariantNumeric: 'tabular-nums' }}>
            {String(status.number ?? '').padStart(2, '0')}
          </div>
          <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 6 }}>
            Reference number — ask the administrator to approve via push / TOTP / email OTP
          </div>
          <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 10 }}>
            Prompt expires in {Math.max(0, Math.round((new Date(status.expiresAt).getTime() - Date.now()) / 1000))}s
          </div>
        </div>
      )}

      {status?.status === 'denied' && (
        <div style={{ textAlign: 'center', padding: '12px 0', color: 'var(--error)', fontSize: 13 }}>
          <IconAlertTriangle size={16} style={{ verticalAlign: '-3px', marginRight: 6 }} />
          Approval denied by the administrator.
        </div>
      )}

      <div style={{ ...s.footer, marginTop: 16 }}>
        <button onClick={() => navigate('/sign-in')} style={{ background: 'none', border: 'none', color: 'var(--brand)', cursor: 'pointer', fontSize: 13 }}>
          ← Back to sign-in
        </button>
      </div>
    </AuthCard>
  );
}
