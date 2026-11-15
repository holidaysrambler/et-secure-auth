import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { registerSW } from 'virtual:pwa-register';
import { SignInPage } from './pages/SignIn.js';
import { SignUpPage } from './pages/SignUp.js';
import { MfaPage } from './pages/Mfa.js';
import { MfaEnrollPage } from './pages/MfaEnroll.js';
import { ForgotPasswordPage } from './pages/ForgotPassword.js';
import { DeviceApprovalPage } from './pages/DeviceApproval.js';
import { initTheme } from './lib/theme.js';
import { startStatusMonitoring } from './lib/connection.js';
import './styles/tokens.css';

// PWA service worker registration (VitePWA — Workbox offline shell caching)
registerSW({ immediate: true });

// Initialise theme before first render (prevents FOUC)
initTheme();
// Start monitoring server status every 10s
startStatusMonitoring(10_000);

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/sign-in"         element={<SignInPage />} />
        <Route path="/sign-up"         element={<SignUpPage />} />
        <Route path="/mfa"             element={<MfaPage />} />
        <Route path="/mfa/enroll"      element={<MfaEnrollPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/device-approval" element={<DeviceApprovalPage />} />
        <Route path="*"                element={<Navigate to="/sign-in" replace />} />
      </Routes>
    </BrowserRouter>
  </React.StrictMode>,
);
