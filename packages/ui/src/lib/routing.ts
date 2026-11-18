/** Role-aware post-authentication routing for the sign-in experience. */

export type Role = 'superadmin' | 'admin' | 'user';

/**
 * Router basename of the hosted PWA. Keep in sync with Vite's `base` ('/app/')
 * and the BrowserRouter `basename`. Native builds set VITE_ROUTER_BASE='/'.
 */
export const APP_BASE = ((import.meta.env.VITE_ROUTER_BASE as string | undefined) ?? '/app').replace(/\/+$/, '');

export function roleFrom(names: string[] | null | undefined): Role {
  const set = new Set((names ?? []).filter(Boolean));
  if (set.has('superadmin')) return 'superadmin';
  if (set.has('admin')) return 'admin';
  return 'user';
}

/** Router-relative destination for a role (e.g. /admin). */
export function destinationFor(role: Role): string {
  if (role === 'superadmin') return '/superadmin';
  if (role === 'admin') return '/admin';
  return '/dashboard';
}

/**
 * Absolute path for full-page navigation (window.location / <a href>).
 * Router-relative destinations must include the basename, otherwise the
 * browser requests e.g. /admin from the static host and gets a 404.
 * Absolute URLs and mailto:/tel: links are left untouched.
 */
export function appHref(destination: string): string {
  const value = (destination ?? '/').trim();
  if (/^(https?:\/\/|\/\/)/i.test(value)) return value;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return value;
  if (!APP_BASE) return value;
  if (value === APP_BASE || value.startsWith(APP_BASE + '/')) return value;
  return APP_BASE + (value.startsWith('/') ? value : '/' + value);
}

/** Treat the default redirect_uri '/' as "not specified" so role routing wins. */
export function isExplicitRedirect(uri: string | null | undefined): boolean {
  const value = (uri ?? '').trim();
  return value.length > 0 && value !== '/';
}
