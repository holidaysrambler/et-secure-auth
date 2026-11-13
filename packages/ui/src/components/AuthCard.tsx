/**
 * SecureAuth — Auth Card Component
 * Premium glassmorphism / solid card, light/dark theme, SVG icons.
 */
import React from 'react';
import { isGlassMode } from '../lib/theme.js';
import { IconShield } from '../lib/icons.js';

// ── Style tokens (CSS vars resolved at runtime) ───────────────
export const s = {
  title:    { fontSize: 24, fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text)', marginBottom: 6 } as React.CSSProperties,
  subtitle: { fontSize: 14, color: 'var(--muted)', marginBottom: 24, lineHeight: 1.5 } as React.CSSProperties,
  field:    { marginBottom: 16 } as React.CSSProperties,
  label:    { display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--muted)', marginBottom: 7, textTransform: 'uppercase' as const, letterSpacing: '.04em' } as React.CSSProperties,
  link:     { color: 'var(--brand)', textDecoration: 'none', fontWeight: 500, fontSize: 14 } as React.CSSProperties,
  footer:   { textAlign: 'center' as const, marginTop: 24, fontSize: 13, color: 'var(--muted)' } as React.CSSProperties,
};

export function AuthCard({ children }: { children: React.ReactNode }) {
  const isGlass = isGlassMode;
  return (
    <div className={`auth-page${isGlass ? ' glass-mode' : ''}`}>
      <div className={`auth-card${isGlass ? ' glass-card' : ''}`}>
        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 32 }}>
          <div style={{
            width: 40, height: 40, borderRadius: 12,
            background: 'linear-gradient(135deg, var(--brand) 0%, var(--brand-dark) 100%)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            boxShadow: '0 4px 14px rgba(97,57,245,.4)',
            flexShrink: 0,
          }}>
            <IconShield size={20} color="#fff" strokeWidth={2} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 17, letterSpacing: '-0.02em', color: 'var(--text)' }}>SecureAuth</div>
            <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 1 }}>Identity Platform</div>
          </div>
        </div>
        {children}
      </div>
    </div>
  );
}

export function FieldInput({
  label, id, type = 'text', value, onChange, placeholder, autoComplete,
}: {
  label: string; id: string; type?: string; value: string;
  onChange: (v: string) => void; placeholder?: string; autoComplete?: string;
}) {
  return (
    <div style={s.field}>
      <label htmlFor={id} style={s.label}>{label}</label>
      <input
        id={id} type={type} value={value}
        autoComplete={autoComplete} placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="field-input"
      />
    </div>
  );
}

export function PrimaryButton({
  children, onClick, disabled, loading,
}: {
  children: React.ReactNode; onClick?: () => void;
  disabled?: boolean; loading?: boolean;
}) {
  return (
    <button
      className="btn-primary"
      style={{ opacity: disabled || loading ? 0.6 : 1 }}
      onClick={onClick}
      disabled={disabled ?? loading}
    >
      {loading
        ? <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}>
            <Spinner /> Loading…
          </span>
        : children}
    </button>
  );
}

export function SecondaryButton({ children, onClick }: { children: React.ReactNode; onClick?: () => void }) {
  return <button className="btn-secondary" onClick={onClick}>{children}</button>;
}

export function ErrorMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return (
    <div role="alert" style={{
      padding: '11px 14px', borderRadius: 'var(--radius)', fontSize: 13,
      background: 'var(--error-bg)', color: 'var(--error)',
      border: '1px solid currentColor', borderColor: 'var(--error)',
      marginBottom: 16, lineHeight: 1.5, opacity: 0.9,
    }}>
      {msg}
    </div>
  );
}

export function SuccessMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return (
    <div role="status" style={{
      padding: '11px 14px', borderRadius: 'var(--radius)', fontSize: 13,
      background: 'var(--success-bg)', color: 'var(--success)',
      marginBottom: 16, lineHeight: 1.5,
    }}>
      {msg}
    </div>
  );
}

function Spinner() {
  return (
    <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2">
      <circle cx="7" cy="7" r="5" strokeDasharray="20" strokeDashoffset="10" style={{ animation: 'spin .7s linear infinite', transformOrigin: 'center' }}/>
    </svg>
  );
}
