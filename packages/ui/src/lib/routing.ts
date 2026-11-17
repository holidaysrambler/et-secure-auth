/** Role-aware post-authentication routing for the sign-in experience. */

export type Role = 'superadmin' | 'admin' | 'user';

export function roleFrom(names: string[] | null | undefined): Role {
  const set = new Set((names ?? []).filter(Boolean));
  if (set.has('superadmin')) return 'superadmin';
  if (set.has('admin')) return 'admin';
  return 'user';
}

export function destinationFor(role: Role): string {
  if (role === 'superadmin') return '/superadmin';
  if (role === 'admin') return '/admin';
  return '/dashboard';
}

/** Treat the default redirect_uri '/' as "not specified" so role routing wins. */
export function isExplicitRedirect(uri: string | null | undefined): boolean {
  const value = (uri ?? '').trim();
  return value.length > 0 && value !== '/';
}
