/**
 * Shows a small "activate this device" banner in native shells until the
 * setup token has been claimed through the hosted sign-in page. Web PWAs are
 * unaffected (no activation is required for the hosted browser app).
 */
import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { installLockListeners, needsUnlock } from '../lib/lock.js';
import {
  getLocalSetupToken, isNativeShell, openActivationUrl,
  registerSetupToken, isClaimed, locallyClaimed, markLocallyClaimed,
} from '../lib/setup.js';

export function SetupGate({ children }: { children: React.ReactNode }) {
  const [active, setActive] = useState(false);
  const [token, setToken] = useState('');
  const [claimed, setClaimed] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    installLockListeners();
    const path = location.pathname;
    if (needsUnlock() && !/\/(sign-in|unlock|auth)(\/|$)/.test(path)) {
      navigate('/sign-in', { replace: true });
    }
  }, [location.pathname, navigate]);

  useEffect(() => {
    if (!isNativeShell()) return;
    let timer: ReturnType<typeof setInterval> | null = null;
    let cancelled = false;

    (async () => {
      const { token: t, isNew } = await getLocalSetupToken();
      if (cancelled) return;
      setToken(t);
      await registerSetupToken(t);
      if (locallyClaimed() || await isClaimed(t)) {
        markLocallyClaimed();
        if (!cancelled) setClaimed(true);
        return;
      }
      setActive(true);
      if (isNew) await openActivationUrl(t);
      timer = setInterval(async () => {
        if (await isClaimed(t)) {
          markLocallyClaimed();
          if (!cancelled) setClaimed(true);
          if (timer) clearInterval(timer);
        }
      }, 4000);
    })();

    return () => { cancelled = true; if (timer) clearInterval(timer); };
  }, []);

  return (
    <>
      {children}
      {active && !claimed && (
        <div style={{
          position: 'fixed', left: 12, right: 12, bottom: 12, zIndex: 9999,
          background: '#fff8e6', border: '1px solid #ffe0a0', borderRadius: 12,
          padding: '12px 14px', boxShadow: '0 6px 24px rgba(0,0,0,.12)',
          color: '#7a5000', fontSize: 13,
        }}>
          <div style={{ fontWeight: 700, marginBottom: 4 }}>Device not activated</div>
          <div style={{ marginBottom: 8 }}>
            Sign in through the activation page that opened in your browser, then this app
            will unlock automatically.
          </div>
          <button
            onClick={() => void openActivationUrl(token)}
            style={{
              background: '#6139F5', color: '#fff', border: 'none', borderRadius: 8,
              padding: '7px 12px', fontSize: 13, fontWeight: 600, cursor: 'pointer',
            }}
          >
            Reopen activation page
          </button>
        </div>
      )}
      {active && claimed && (
        <div style={{
          position: 'fixed', left: 12, right: 12, bottom: 12, zIndex: 9999,
          background: '#eaf7ee', border: '1px solid #b7e4c4', borderRadius: 12,
          padding: '12px 14px', color: '#1b6b36', fontSize: 13, fontWeight: 600,
        }}>
          Device activated. You can close the browser window.
        </div>
      )}
    </>
  );
}
