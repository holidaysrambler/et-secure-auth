/**
 * SecureAuth — Theme System
 * Light / Dark / System-follow, glass morphism for Electron/iOS.
 */
export type Theme = 'light' | 'dark' | 'system';

export function getTheme(): Theme {
  return (localStorage.getItem('sa_theme') as Theme) ?? 'system';
}

export function setTheme(t: Theme): void {
  localStorage.setItem('sa_theme', t);
  applyTheme(t);
}

export function resolveTheme(t: Theme): 'light' | 'dark' {
  if (t !== 'system') return t;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function applyTheme(t: Theme): void {
  const resolved = resolveTheme(t);
  document.documentElement.setAttribute('data-theme', resolved);
}

export function initTheme(): void {
  applyTheme(getTheme());
  // Follow system changes
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    if (getTheme() === 'system') applyTheme('system');
  });
}

// Is this running in Electron or Capacitor iOS (glassmorphism mode)?
export const isGlassMode: boolean =
  typeof window !== 'undefined' && (
    !!(window as unknown as { electronAPI?: unknown }).electronAPI ||
    (typeof (globalThis as unknown as { Capacitor?: { getPlatform?: () => string } }).Capacitor !== 'undefined' &&
      (globalThis as unknown as { Capacitor: { getPlatform: () => string } }).Capacitor.getPlatform() === 'ios')
  );
