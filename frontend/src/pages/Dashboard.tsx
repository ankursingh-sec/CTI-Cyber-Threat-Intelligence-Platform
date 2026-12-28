import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { StatCard } from '../components/dashboard/StatCard';
import { RecentAnalyses } from '../components/dashboard/RecentAnalyses';
import { TopThreats } from '../components/dashboard/TopThreats';
import { ThreatActivityChart } from '../components/dashboard/ThreatActivityChart';
import { LatestAlerts } from '../components/dashboard/LatestAlerts';
import { LatestNewsWidget } from '../components/dashboard/LatestNewsWidget';
import { LatestMalwareWidget } from '../components/dashboard/LatestMalwareWidget';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { Button } from '../components/common/Button';
import { Modal } from '../components/common/Modal';
import { IOCSearch } from '../components/ioc/IOCSearch';
import {
  getDashboardStats,
  getRecentAnalyses,
  getTopThreats,
  getThreatActivityChart,
  getLatestAlerts,
  analyzeIOC
} from '../services/api';
import { Search, ShieldAlert, Bug, Users, Activity, Plus } from 'lucide-react';

export const Dashboard: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<any>(null);
  const [recentAnalyses, setRecentAnalyses] = useState<any[]>([]);
  const [topThreats, setTopThreats] = useState<any[]>([]);
  const [activityChart, setActivityChart] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [showSearchModal, setShowSearchModal] = useState(false);
  const [isAnalyzingNew, setIsAnalyzingNew] = useState(false);

  const loadDashboardData = async () => {
    try {
      const [statsRes, recentRes, topRes, chartRes, alertsRes] = await Promise.all([
        getDashboardStats(),
        getRecentAnalyses(),
        getTopThreats(),
        getThreatActivityChart(),
        getLatestAlerts(),
      ]);
      setStats(statsRes);
      setRecentAnalyses(recentRes);
      setTopThreats(topRes);
      setActivityChart(chartRes);
      setAlerts(alertsRes);
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboardData();
  }, [location.key]);

  const handleSearchNew = async (target: string) => {
    if (!target || !target.trim()) return;
    setIsAnalyzingNew(true);
    try {
      const res = await analyzeIOC(target.trim());
      setShowSearchModal(false);
      navigate(`/ioc/${encodeURIComponent(target.trim())}`, {
        state: { initialJob: res },
      });
    } catch (err) {
      console.error('New IOC analysis error:', err);
      setShowSearchModal(false);
      navigate(`/ioc/${encodeURIComponent(target.trim())}`);
    } finally {
      setIsAnalyzingNew(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <PageHeader title="Security Overview" subtitle="Real-time CTI telemetry and active threat indicators" />
        <SkeletonLoader type="stat" />
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7"><SkeletonLoader type="card" /></div>
          <div className="lg:col-span-5"><SkeletonLoader type="card" /></div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Overview"
        subtitle="Real-time threat intelligence telemetry and active indicator monitoring"
        badge={
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-950/80 border border-emerald-800 text-emerald-400 text-xs font-mono font-semibold">
            <Activity className="w-3.5 h-3.5 animate-pulse-subtle" /> LIVE MONITORING
          </span>
        }
        actions={
          <Button
            variant="primary"
            size="sm"
            icon={<Plus className="w-4 h-4" />}
            onClick={() => setShowSearchModal(true)}
          >
            Analyze New IOC
          </Button>
        }
      />

      {/* Row 1: Exactly Four Primary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total IOCs Analyzed"
          value={stats?.totalIOCsAnalyzed ?? 0}
          trend={stats?.kpiTrends?.totalIOCs}
          icon={<Search className="w-5 h-5" />}
          color="blue"
        />
        <StatCard
          title="High Risk Threats"
          value={stats?.highRiskThreats ?? 0}
          trend={stats?.kpiTrends?.highRisk}
          icon={<ShieldAlert className="w-5 h-5" />}
          color="red"
        />
        <StatCard
          title="Malware Families"
          value={stats?.malwareFamilies ?? 0}
          trend={stats?.kpiTrends?.malware}
          icon={<Bug className="w-5 h-5" />}
          color="purple"
        />
        <StatCard
          title="Threat Actors"
          value={stats?.threatActors ?? 0}
          trend={stats?.kpiTrends?.actors}
          icon={<Users className="w-5 h-5" />}
          color="amber"
        />
      </div>

      {/* Row 2: Recent Threat Analyses (Left) & Top Threats (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7">
          <RecentAnalyses items={recentAnalyses} onAnalyzeNew={() => setShowSearchModal(true)} />
        </div>
        <div className="lg:col-span-5">
          <TopThreats threats={topThreats} />
        </div>
      </div>

      {/* Row 3: Threat Activity 7-day Area Chart (Left) & Latest Alerts (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7">
          <ThreatActivityChart data={activityChart} />
        </div>
        <div className="lg:col-span-5">
          <LatestAlerts alerts={alerts} />
        </div>
      </div>

      {/* Row 4: Live Cybersecurity News & Malware Strains Widgets */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <LatestNewsWidget />
        <LatestMalwareWidget />
      </div>

      {/* Quick Search Modal */}
      {showSearchModal && (
        <Modal
          isOpen={showSearchModal}
          onClose={() => setShowSearchModal(false)}
          title="Analyze New Indicator"
          maxWidth="xl"
        >
          <div className="py-2">
            <IOCSearch onSearch={handleSearchNew} isLoading={isAnalyzingNew} />
          </div>
        </Modal>
      )}
    </div>
  );
};
