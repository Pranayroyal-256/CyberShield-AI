import React, { Suspense, lazy, useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/layout/AppLayout';
import ProtectedRoute from './components/common/ProtectedRoute';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import AnomalyDetectionPage from './pages/AnomalyDetectionPage';
import CopilotPage from './pages/CopilotPage';
import DashboardPage from './pages/DashboardPage';
import ETIEPage from './pages/ETIEPage';
import FileScannerPage from './pages/FileScannerPage';
import ForensicsTimelinePage from './pages/ForensicsTimelinePage';
import IpAnalyzerPage from './pages/IpAnalyzerPage';
import LoginPage from './pages/LoginPage';
import MitreExplorerPage from './pages/MitreExplorerPage';
import NotFoundPage from './pages/NotFoundPage';
import RegisterPage from './pages/RegisterPage';
import ReportsPage from './pages/ReportsPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import SecurityPosturePage from './pages/SecurityPosturePage';
import SettingsPage from './pages/SettingsPage';
import ThreatIntelligencePage from './pages/ThreatIntelligencePage';
import ThreatInvestigationPage from './pages/ThreatInvestigationPage';
import ThreatMonitoringPage from './pages/ThreatMonitoringPage';
import UrlScannerPage from './pages/UrlScannerPage';
import { healthService } from './services/api';

const ThreatGlobePage = lazy(() => import('./pages/ThreatGlobePage'));

function AppRoutes() {
  const { user, logout } = useAuth();
  const [systemHealth, setSystemHealth] = useState(null);

  useEffect(() => {
    let mounted = true;
    healthService
      .check()
      .then((data) => {
        if (mounted) setSystemHealth(data);
      })
      .catch(() => {
        if (mounted) setSystemHealth({ status: 'offline' });
      });
    return () => {
      mounted = false;
    };
  }, []);

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />

      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppLayout systemHealth={systemHealth} user={user} onLogout={logout} />
          </ProtectedRoute>
        }
      >
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="scanner/url" element={<UrlScannerPage />} />
        <Route path="scanner/ip" element={<IpAnalyzerPage />} />
        <Route path="scanner/file" element={<FileScannerPage />} />
        <Route path="etie" element={<ETIEPage />} />
        <Route path="investigations" element={<ThreatInvestigationPage />} />
        <Route path="monitoring" element={<ThreatMonitoringPage />} />
        <Route path="mitre" element={<MitreExplorerPage />} />
        <Route path="forensics" element={<ForensicsTimelinePage />} />
        <Route path="anomaly" element={<AnomalyDetectionPage />} />
        <Route path="posture" element={<SecurityPosturePage />} />
        <Route path="threats" element={<ThreatIntelligencePage />} />
        <Route
          path="globe"
          element={
            <Suspense
              fallback={
                <div className="cyber-glass rounded-2xl p-10 text-center text-xs font-mono text-[#00F5FF]">
                  INITIALIZING 3D THREAT GLOBE...
                </div>
              }
            >
              <ThreatGlobePage />
            </Suspense>
          }
        />
        <Route path="history" element={<ScanHistoryPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="copilot" element={<CopilotPage />} />
        <Route path="settings" element={<SettingsPage systemHealth={systemHealth} />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
