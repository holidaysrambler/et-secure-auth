import React from 'react';

const styles: Record<string, React.CSSProperties> = {
  wrapper: {
    display: 'flex', flexDirection: 'column', alignItems: 'center',
    justifyContent: 'center', minHeight: '100vh', padding: '24px',
  },
  card: {
    background: 'var(--surface)', borderRadius: 'var(--radius)',
    boxShadow: 'var(--shadow)', padding: '40px 36px',
    width: '100%', maxWidth: '420px',
  },
  logo: {
    display: 'flex', alignItems: 'center', gap: '10px',
    marginBottom: '32px', justifyContent: 'center',
  },
  logoIcon: {
    width: 36, height: 36, borderRadius: 8,
    background: 'var(--brand)', display: 'flex',
    alignItems: 'center', justifyContent: 'center',
    color: '#fff', fontSize: 18, fontWeight: 700,
  },
  logoText: { fontSize: 20, fontWeight: 700, color: 'var(--text)' },
  title: { fontSize: 22, fontWeight: 700, marginBottom: 8 },
  subtitle: { fontSize: 14, color: 'var(--muted)', marginBottom: 28 },
  field: { marginBottom: 16 },
  label: { display: 'block', fontSize: 13, fontWeight: 500, marginBottom: 6, color: 'var(--muted)' },
  input: {
    width: '100%', padding: '11px 14px', border: '1.5px solid var(--border)',
    borderRadius: 8, fontSize: 15, outline: 'none', background: '#fff',
    transition: 'border-color .15s',
  },
  btn: {
    width: '100%', padding: '12px', background: 'var(--brand)',
    color: '#fff', border: 'none', borderRadius: 8, fontSize: 15,
    fontWeight: 600, cursor: 'pointer', marginTop: 8, transition: 'background .15s',
  },
  btnSecondary: {
    width: '100%', padding: '12px', background: 'transparent',
    color: 'var(--brand)', border: '1.5px solid var(--brand)',
    borderRadius: 8, fontSize: 15, fontWeight: 600, cursor: 'pointer',
    marginTop: 8,
  },
  error: {
    background: '#fce8e6', border: '1px solid #f5c6c2',
    borderRadius: 8, padding: '10px 14px', fontSize: 13,
    color: 'var(--error)', marginBottom: 16,
  },
  success: {
    background: '#e6f4ea', border: '1px solid #b7dfbf',
    borderRadius: 8, padding: '10px 14px', fontSize: 13,
    color: 'var(--success)', marginBottom: 16,
  },
  divider: {
    display: 'flex', alignItems: 'center', gap: 12,
    margin: '24px 0', color: 'var(--muted)', fontSize: 13,
  },
  divLine: { flex: 1, height: 1, background: 'var(--border)' },
  link: { color: 'var(--brand)', textDecoration: 'none', fontWeight: 500 },
  footer: { textAlign: 'center' as const, marginTop: 24, fontSize: 13, color: 'var(--muted)' },
};

export const s = styles;

export function AuthCard({ children }: { children: React.ReactNode }) {
  return (
    <div style={styles.wrapper}>
      <div style={styles.card}>
        <div style={styles.logo}>
          <div style={styles.logoIcon}>SA</div>
          <div>
            <span style={styles.logoText}>SecureAuth</span>
            <div style={{ fontSize: 11, color: 'var(--muted)', marginTop: 2 }}>Protected identity access</div>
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
    <div style={styles.field}>
      <label htmlFor={id} style={styles.label}>{label}</label>
      <input
        id={id} type={type} value={value} autoComplete={autoComplete}
        placeholder={placeholder} onChange={(e) => onChange(e.target.value)}
        style={styles.input}
        onFocus={(e) => { e.target.style.borderColor = 'var(--brand)'; }}
        onBlur={(e) => { e.target.style.borderColor = 'var(--border)'; }}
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
      style={{ ...styles.btn, opacity: disabled || loading ? 0.6 : 1 }}
      onClick={onClick} disabled={disabled ?? loading}
    >
      {loading ? 'Please wait…' : children}
    </button>
  );
}

export function SecondaryButton({ children, onClick }: { children: React.ReactNode; onClick?: () => void }) {
  return <button style={styles.btnSecondary} onClick={onClick}>{children}</button>;
}

export function ErrorMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return <div role="alert" style={styles.error}>{msg}</div>;
}

export function SuccessMsg({ msg }: { msg: string | null }) {
  if (!msg) return null;
  return <div role="status" style={styles.success}>{msg}</div>;
}
