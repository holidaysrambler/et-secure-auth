import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { registerSW } from 'virtual:pwa-register';
import { SignInPage } from './pages/SignIn.js';
import { SignUpPage } from './pages/SignUp.js';
import { MfaPage } from './pages/Mfa.js';
import { MfaEnrollPage } from './pages/MfaEnroll.js';
import { OnboardingPage } from './pages/Onboarding.js';
import { ForgotPasswordPage } from './pages/ForgotPassword.js';
import { DeviceApprovalPage } from './pages/DeviceApproval.js';
import { DashboardPage } from './pages/Dashboard.js';
import { AuthPage, ClaimPage } from './pages/Auth.js';
import { UnlockPage } from './pages/UnlockPage.js';
import { SetupGate } from './components/SetupGate.js';
import { initTheme } from './lib/theme.js';
import { startStatusMonitoring } from './lib/connection.js';
import { hydrateSecureStorage } from './lib/secureStore.js';
import './styles/tokens.css';

// PWA service worker registration (VitePWA — Workbox offline shell caching)
registerSW({ immediate: true });

// Initialise theme before first render (prevents FOUC)
initTheme();

// Decrypt the stored admin token (AES-GCM at rest) BEFORE anything can call
// authHeaders() — otherwise the first API requests would fire unauthenticated.
// Never rejects; plaintext-mode deployments hydrate instantly.
async function boot(): Promise<void> {
  await hydrateSecureStorage();
  // Start monitoring server status every 10s
  startStatusMonitoring(10_000);

  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <BrowserRouter basename={import.meta.env.VITE_ROUTER_BASE ?? '/app'}>
        <SetupGate>
        <Routes>
          <Route path="/sign-in"         element={<SignInPage />} />
          <Route path="/sign-up"         element={<SignUpPage />} />
          <Route path="/auth"            element={<AuthPage />} />
          <Route path="/auth/claim"      element={<ClaimPage />} />
          <Route path="/unlock"          element={<UnlockPage />} />
          <Route path="/mfa"             element={<MfaPage />} />
          <Route path="/mfa/enroll"      element={<MfaEnrollPage />} />
          <Route path="/onboarding"     element={<OnboardingPage />} />
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
          <Route path="/device-approval" element={<DeviceApprovalPage />} />
          <Route path="/dashboard"       element={<DashboardPage />} />
          <Route path="/admin"           element={<DashboardPage />} />
          <Route path="/superadmin"      element={<DashboardPage />} />
          <Route path="*"                element={<Navigate to="/sign-in" replace />} />
        </Routes>
        </SetupGate>
      </BrowserRouter>
    </React.StrictMode>,
  );
}

void boot();
