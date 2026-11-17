// Stub for `virtual:pwa-register` in the Capacitor build.
//
// The native shell ships its assets inside the APK and updates them with the
// app, so a service worker would only serve stale content. vite.config.ts
// aliases the virtual module here when CAPACITOR_BUILD=1.
export function registerSW(_options?: unknown): () => Promise<void> {
  return async () => undefined;
}
