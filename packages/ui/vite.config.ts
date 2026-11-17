import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { VitePWA } from 'vite-plugin-pwa';
import { fileURLToPath } from 'node:url';

// The web build is hosted under /app/ (landing page owns the domain root).
// The Capacitor build loads the same bundle from the WebView root, so it sets
// VITE_BASE=/ and CAPACITOR_BUILD=1 (no service worker inside the native shell).
const base = process.env['VITE_BASE'] ?? '/app/';
const capacitorBuild = process.env['CAPACITOR_BUILD'] === '1';

export default defineConfig({
  base,
  resolve: capacitorBuild
    ? {
        alias: {
          'virtual:pwa-register': fileURLToPath(
            new URL('./src/lib/pwaRegisterStub.ts', import.meta.url),
          ),
        },
      }
    : undefined,
  plugins: [
    react(),
    ...(capacitorBuild ? [] : [
      VitePWA({
        registerType: 'autoUpdate',
        manifest: {
          id: base,
          name: 'SecureAuth',
          short_name: 'SecureAuth',
          description: 'engineersTech SecureAuth — MFA/2FA identity platform',
          start_url: base,
          scope: base,
          display: 'standalone',
          orientation: 'any',
          background_color: '#f5f5f7',
          theme_color: '#6139F5',
          icons: [
            { src: 'icons/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
            { src: 'icons/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
          ],
        },
        workbox: {
          globPatterns: ['**/*.{js,css,html,svg,png,ico,woff2}'],
          navigateFallback: `${base}index.html`,
          navigateFallbackDenylist: [/^\/api/, /^\/oidc/],
        },
        devOptions: {
          enabled: true,
          type: 'module',
        },
      }),
    ]),
  ],
  server: {
    port: 3001,
    proxy: {
      '/api': 'http://localhost:3000',
      '/oidc': 'http://localhost:3000',
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
});
