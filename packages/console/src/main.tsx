import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { initTheme } from './lib/theme.js';
import { hydrateSecureStorage } from './lib/secureStore.js';
import './styles/tokens.css';
import { Layout } from './components/Layout.js';
import { DashboardPage } from './pages/Dashboard.js';
import { UsersPage } from './pages/Users.js';
import { RolesPage } from './pages/Roles.js';
import { ApplicationsPage } from './pages/Applications.js';
import { OrganizationsPage } from './pages/Organizations.js';
import { AuditLogPage } from './pages/AuditLog.js';
import { AdminLoginPage } from './pages/AdminLogin.js';
import { SessionsPage } from './pages/Sessions.js';
import { DeviceApprovalsPage } from './pages/DeviceApprovals.js';
import { PendingDevicesPage } from './pages/PendingDevices.js';
import { SettingsPage } from './pages/Settings.js';

initTheme();

// Decrypt the stored admin token (AES-GCM at rest) before the first render —
// Layout and every page read it synchronously via getAdminToken().
async function boot(): Promise<void> {
  await hydrateSecureStorage();
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <BrowserRouter basename="/console">
        <Routes>
          <Route path="/login" element={<AdminLoginPage />} />
          <Route element={<Layout />}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard"      element={<DashboardPage />} />
            <Route path="/users"          element={<UsersPage />} />
            <Route path="/roles"          element={<RolesPage />} />
            <Route path="/applications"   element={<ApplicationsPage />} />
            <Route path="/organizations"  element={<OrganizationsPage />} />
            <Route path="/sessions"       element={<SessionsPage />} />
            <Route path="/device-approvals" element={<DeviceApprovalsPage />} />
            <Route path="/pending-devices" element={<PendingDevicesPage />} />
            <Route path="/settings"       element={<SettingsPage />} />
            <Route path="/logs"           element={<AuditLogPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </React.StrictMode>,
  );
}

void boot();
