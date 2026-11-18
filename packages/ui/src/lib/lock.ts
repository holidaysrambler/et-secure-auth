/** Lock-state tracking: every wake/sleep/restart requires a fresh approval. */
const FLAG = 'sa_needs_unlock';
const DEVICE = 'secureauth_device_id';

export function markLocked(): void {
  try { localStorage.setItem(FLAG, '1'); } catch { /* storage unavailable */ }
}
export function needsUnlock(): boolean {
  try { return localStorage.getItem(FLAG) === '1'; } catch { return false; }
}
export function clearLocked(): void {
  try { localStorage.removeItem(FLAG); } catch { /* ignore */ }
}
export function getDeviceId(): string {
  let id = '';
  try { id = localStorage.getItem(DEVICE) ?? ''; } catch { /* ignore */ }
  if (!id) {
    id = crypto.randomUUID();
    try { localStorage.setItem(DEVICE, id); } catch { /* ignore */ }
  }
  return id;
}
export function installLockListeners(): void {
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') markLocked();
  });
  window.addEventListener('pagehide', () => markLocked());
  window.addEventListener('beforeunload', () => markLocked());
}
