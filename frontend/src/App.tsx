import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppLayout } from './components/layout/AppLayout';

// Page Components
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { IOCAnalysis } from './pages/IOCAnalysis';
import { IOCReport } from './pages/IOCReport';
import { ThreatActors } from './pages/ThreatActors';
import { ThreatActorDetail } from './pages/ThreatActorDetail';
import { MalwarePage } from './pages/Malware';
import { MalwareDetail } from './pages/MalwareDetail';
import { CVEsPage } from './pages/CVEs';
import { CVEDetail } from './pages/CVEDetail';
import { MITREPage } from './pages/MITRE';
import { MITREDetail } from './pages/MITREDetail';
import { ReportsPage } from './pages/Reports';
import { TimelinePage } from './pages/Timeline';
import { SettingsPage } from './pages/Settings';
import { NewsPage } from './pages/News';
import { NewsDetailPage } from './pages/NewsDetail';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated } = useAuth();
  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Auth Route */}
          <Route path="/login" element={<Login />} />

          {/* Protected CTI Platform Routes within AppLayout Shell */}
          <Route
            element={
              <ProtectedRoute>
                <AppLayout />
              </ProtectedRoute>
            }
          >
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<Dashboard />} />

            <Route path="/ioc" element={<IOCAnalysis />} />
            <Route path="/ioc/:id" element={<IOCReport />} />

            <Route path="/threat-actors" element={<ThreatActors />} />
            <Route path="/threat-actors/:id" element={<ThreatActorDetail />} />

            <Route path="/malware" element={<MalwarePage />} />
            <Route path="/malware/:id" element={<MalwareDetail />} />

            <Route path="/cves" element={<CVEsPage />} />
            <Route path="/cves/:id" element={<CVEDetail />} />

            <Route path="/mitre" element={<MITREPage />} />
            <Route path="/mitre/:id" element={<MITREDetail />} />

            <Route path="/news" element={<NewsPage />} />
            <Route path="/news/:id" element={<NewsDetailPage />} />

            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/reports/:id" element={<ReportsPage />} />

            <Route path="/timeline" element={<TimelinePage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>

          {/* Catch-all fallback */}
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
