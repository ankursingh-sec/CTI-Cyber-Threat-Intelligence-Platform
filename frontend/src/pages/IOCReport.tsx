import React, { useEffect, useState } from 'react';
import { useParams, useNavigate, useLocation } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { Badge } from '../components/common/Badge';
import { Button } from '../components/common/Button';
import { Modal } from '../components/common/Modal';
import { ThreatScoreGauge } from '../components/ioc/ThreatScoreGauge';
import { IntelligenceSourceCard } from '../components/ioc/IntelligenceSourceCard';
import { AIThreatSummary } from '../components/ioc/AIThreatSummary';
import { AIExplanationModal } from '../components/ioc/AIExplanationModal';
import { MITRETechniquesList } from '../components/ioc/MITRETechniquesList';
import { RelationshipGraph } from '../components/ioc/RelationshipGraph';
import { InvestigationTimeline } from '../components/timeline/InvestigationTimeline';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { IOCSearch } from '../components/ioc/IOCSearch';
import { getIOCDetail, analyzeIOC, explainAIAnalysis, getJobStatus } from '../services/api';
import { exportIOCReportToPdf } from '../utils/pdfExport';
import { IOC, AIExplanation } from '../types';
import { ArrowLeft, Download, Search, Plus, Code2, Globe, Clock, ShieldAlert } from 'lucide-react';
import { JobProgressBar } from '../components/common/JobProgressBar';
import { useSocket } from '../utils/useSocket';
import { isPrivateIP } from '../services/api';

export const IOCReport: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const location = useLocation();
  const initialJob = (location.state as any)?.initialJob;

  const [ioc, setIoc] = useState<IOC | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'overview' | 'raw'>('overview');
  const [showSearchModal, setShowSearchModal] = useState(false);
  const [isAnalyzingNew, setIsAnalyzingNew] = useState(false);
  const [explanationData, setExplanationData] = useState<AIExplanation | null>(null);
  const [explanationModalOpen, setExplanationModalOpen] = useState(false);
  const [isExplaining, setIsExplaining] = useState(false);

  // Active Job ID tracked for socket updates and resilient polling fallback
  const [activeJobId, setActiveJobId] = useState<string | null>(() => initialJob?.jobId || null);

  // Job progress tracking state
  const [jobState, setJobState] = useState<{
    status: string;
    stage: string;
    progress: number;
    error?: string | null;
  } | null>(() => {
    if (initialJob?.jobId && (initialJob.jobStatus === 'QUEUED' || initialJob.jobStatus === 'PROCESSING')) {
      return {
        status: initialJob.jobStatus,
        stage: initialJob.jobStage || 'QUEUED',
        progress: initialJob.jobProgress || 10,
        error: null,
      };
    }
    return null;
  });

  const reloadIOC = async () => {
    if (!id) return;
    try {
      const data = await getIOCDetail(decodeURIComponent(id));
      setIoc(data);
      if (data?.aiAnalysis?.explanation) {
        setExplanationData(data.aiAnalysis.explanation);
      }
    } catch (err) {
      console.error('Failed to reload IOC report:', err);
    }
  };

  // Helper to determine if a socket analysis event corresponds to the current page
  const isRelevantJob = (eventData: any) => {
    if (!eventData) return false;
    const cleanId = id ? decodeURIComponent(id).toLowerCase().trim() : '';
    const eventIndicator = eventData.indicator ? String(eventData.indicator).toLowerCase().trim() : '';
    const currentIocValue = ioc?.value ? String(ioc.value).toLowerCase().trim() : '';
    const currentIocId = ioc?.id ? String(ioc.id).toLowerCase().trim() : '';
    const eventIocId = eventData.iocId ? String(eventData.iocId).toLowerCase().trim() : '';
    const eventJobId = eventData.jobId ? String(eventData.jobId) : '';
    const eventInvId = eventData.investigationId ? String(eventData.investigationId) : '';

    return Boolean(
      (cleanId && (cleanId === eventIndicator || cleanId === eventIocId || cleanId === eventJobId || cleanId === eventInvId)) ||
      (currentIocValue && (currentIocValue === eventIndicator || currentIocValue === eventIocId)) ||
      (currentIocId && (currentIocId === eventIocId || currentIocId === cleanId)) ||
      (activeJobId && activeJobId === eventJobId)
    );
  };

  // Socket.IO event listeners for user-isolated analysis events
  useSocket(
    (eventData) => {
      if (isRelevantJob(eventData)) {
        if (eventData.jobId && !activeJobId) {
          setActiveJobId(eventData.jobId);
        }
        setJobState({
          status: eventData.status || 'PROCESSING',
          stage: eventData.stage || 'PROCESSING',
          progress: eventData.progress ?? 50,
          error: eventData.error || null,
        });
      }
    },
    (eventData) => {
      if (isRelevantJob(eventData)) {
        setJobState({
          status: eventData.status || 'COMPLETED',
          stage: 'COMPLETED',
          progress: 100,
        });
        reloadIOC();
      }
    },
    (eventData) => {
      if (isRelevantJob(eventData)) {
        setJobState({
          status: 'FAILED',
          stage: 'FAILED',
          progress: 100,
          error: eventData.error || 'Analysis failed',
        });
      }
    }
  );

  useEffect(() => {
    // When id or navigation key changes, cleanly initialize job state from navigation state
    const navJob = (location.state as any)?.initialJob;
    if (navJob?.jobId && (navJob.value === id || navJob.indicator === id || !id)) {
      setActiveJobId(navJob.jobId);
      setJobState({
        status: navJob.jobStatus || 'QUEUED',
        stage: navJob.jobStage || 'QUEUED',
        progress: navJob.jobProgress || 10,
        error: null,
      });
    } else {
      setActiveJobId(null);
      setJobState(null);
    }

    async function loadIOC() {
      if (!id) return;
      setLoading(true);
      try {
        const decoded = decodeURIComponent(id);
        const data = await getIOCDetail(decoded);
        setIoc(data);
        if (data?.aiAnalysis?.explanation) {
          setExplanationData(data.aiAnalysis.explanation);
        }

        // Browser Refresh / Initial Load Restoration
        if (data?.jobId) {
          setActiveJobId(data.jobId);
        }
        if (data?.jobStatus === 'QUEUED' || data?.jobStatus === 'PROCESSING') {
          setJobState({
            status: data.jobStatus,
            stage: data.jobStage || data.jobStatus,
            progress: data.jobProgress || 10,
            error: null,
          });
        } else if (data?.jobId) {
          const job = await getJobStatus(data.jobId);
          if (job && (job.status === 'QUEUED' || job.status === 'PROCESSING')) {
            setJobState({
              status: job.status,
              stage: job.stage,
              progress: job.progress,
              error: job.error,
            });
          }
        }
      } catch (err) {
        console.error('Failed to fetch IOC report:', err);
      } finally {
        setLoading(false);
      }
    }
    loadIOC();
  }, [id, location.key]);

  // Polling fallback to guarantee state synchronization even if WebSocket drops
  useEffect(() => {
    if (!activeJobId || !jobState || (jobState.status !== 'QUEUED' && jobState.status !== 'PROCESSING')) {
      return;
    }

    const interval = setInterval(async () => {
      try {
        const job = await getJobStatus(activeJobId);
        if (!job) return;

        if (job.status === 'COMPLETED' || job.status === 'COMPLETED_WITH_WARNINGS') {
          setJobState({
            status: job.status,
            stage: 'COMPLETED',
            progress: 100,
          });
          reloadIOC();
          clearInterval(interval);
        } else if (job.status === 'FAILED') {
          setJobState({
            status: 'FAILED',
            stage: 'FAILED',
            progress: 100,
            error: job.error || 'Analysis failed',
          });
          clearInterval(interval);
        } else {
          setJobState({
            status: job.status,
            stage: job.stage,
            progress: job.progress,
            error: job.error,
          });
        }
      } catch (err) {
        // Silently continue polling
      }
    }, 3000);

    return () => clearInterval(interval);
  }, [activeJobId, jobState?.status]);

  const handleExplain = async () => {
    if (!ioc) return;
    if (explanationData) {
      setExplanationModalOpen(true);
      return;
    }

    setIsExplaining(true);
    try {
      const res = await explainAIAnalysis(ioc.id);
      if (res) {
        setExplanationData(res);
        setExplanationModalOpen(true);
      }
    } catch (err) {
      console.error('Failed to fetch AI explanation:', err);
    } finally {
      setIsExplaining(false);
    }
  };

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
        <SkeletonLoader type="card" />
        <SkeletonLoader type="card" />
      </div>
    );
  }

  if (!ioc) {
    return (
      <div className="text-center py-12 space-y-4">
        <h2 className="text-xl font-bold font-mono text-slate-200">Indicator Not Found</h2>
        <Button onClick={() => navigate('/ioc')}>Return to Search</Button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb & Action Header */}
      <PageHeader
        title={ioc.value}
        subtitle={`${ioc.type} Indicator • Analyzed ${ioc.analyzedAt.slice(0, 10)}`}
        badge={<Badge level={ioc.riskLevel} size="lg" />}
        actions={
          <>
            <Button variant="outline" size="sm" icon={<ArrowLeft className="w-4 h-4" />} onClick={() => navigate('/ioc')}>
              Back
            </Button>

            <Button
              variant="primary"
              size="sm"
              icon={<Search className="w-4 h-4" />}
              onClick={() => setShowSearchModal(true)}
            >
              Analyze New
            </Button>

            <Button
              variant="secondary"
              size="sm"
              icon={<Download className="w-4 h-4" />}
              onClick={() => exportIOCReportToPdf(ioc)}
            >
              Export PDF
            </Button>
          </>
        }
      />

      {/* Live Asynchronous Background Job Progress Bar */}
      {jobState && (
        <JobProgressBar
          status={jobState.status}
          stage={jobState.stage}
          progress={jobState.progress}
          indicator={ioc?.value || (id ? decodeURIComponent(id) : undefined)}
          error={jobState.error}
        />
      )}

      {/* Main IOC Summary Card */}
      <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-6 grid grid-cols-1 md:grid-cols-12 gap-6 items-center">
        <div className="md:col-span-8 space-y-3 font-mono">
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
            <span className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-blue-400 font-bold uppercase">
              {ioc.type}
            </span>
            {ioc.country && (
              <span className="flex items-center gap-1">
                <Globe className="w-3.5 h-3.5 text-slate-400" /> {ioc.country}
              </span>
            )}
            <span className="flex items-center gap-1">
              <Clock className="w-3.5 h-3.5 text-slate-400" /> Last seen {ioc.lastSeen}
            </span>
          </div>

          <h2 className="text-2xl sm:text-3xl font-extrabold text-slate-100 break-all">
            {ioc.value}
          </h2>

          <div className="flex flex-wrap items-center gap-2 pt-2">
            <span className="text-xs text-slate-400">Threat Status:</span>
            <Badge level={ioc.riskLevel} />
          </div>
        </div>

        {/* Visual Threat Score Ring Gauge */}
        <div className="md:col-span-4 flex justify-center md:justify-end border-t md:border-t-0 md:border-l border-slate-800 pt-4 md:pt-0 md:pl-6">
          <ThreatScoreGauge score={ioc.riskScore} riskLevel={ioc.riskLevel} />
        </div>
      </div>

      {/* RFC 1918 Private IP Informational Banner */}
      {isPrivateIP(ioc.value) && (
        <div className="bg-slate-900/90 border border-blue-500/30 rounded-2xl p-5 flex items-start gap-4 shadow-lg font-mono">
          <div className="p-2 rounded-xl bg-blue-500/10 border border-blue-500/20 text-blue-400 shrink-0">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <h4 className="text-sm font-bold text-blue-300 flex items-center gap-2">
              RFC 1918 Private / Internal Local Network Address
              <span className="text-[10px] px-2 py-0.5 rounded bg-blue-500/20 text-blue-300 uppercase font-bold">
                Internal LAN
              </span>
            </h4>
            <p className="text-xs text-slate-300 leading-relaxed">
              <strong className="text-slate-100">{ioc.value}</strong> belongs to an internal, non-routable private IP subnet. Global public threat intelligence feeds (VirusTotal, AbuseIPDB, AlienVault OTX) do not index private network traffic. Threat score of 0 / LOW indicates no external malicious reputation on public registries.
            </p>
          </div>
        </div>
      )}

      {/* Tabs Bar */}
      <div className="flex border-b border-slate-800 text-xs font-mono">
        <button
          onClick={() => setActiveTab('overview')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors ${
            activeTab === 'overview'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Investigation Report
        </button>
        <button
          onClick={() => setActiveTab('raw')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors flex items-center gap-1.5 ${
            activeTab === 'raw'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Code2 className="w-3.5 h-3.5" /> Raw Data JSON
        </button>
      </div>

      {activeTab === 'overview' ? (
        <div className="space-y-6">
          {/* Intelligence Sources Cards */}
          <div>
            <h3 className="text-sm font-mono font-bold uppercase text-slate-400 mb-3 tracking-wider">
              Intelligence Sources & Telemetry
            </h3>
            <IntelligenceSourceCard sources={ioc.sources} />
          </div>

          {/* AI Threat Assessment & Analyst Assistant */}
          <AIThreatSummary
            ioc={ioc}
            onExplain={handleExplain}
            isLoading={isExplaining}
          />

          {/* MITRE ATT&CK Section */}
          <MITRETechniquesList techniqueIds={ioc.mitreTechniques} mitreSource={ioc.sources?.mitre} />

          {/* Relationship Network Graph */}
          <RelationshipGraph ioc={ioc} />

          {/* Chronological Investigation Timeline */}
          <InvestigationTimeline entityType="IOC" entityId={ioc.id} />
        </div>
      ) : (
        <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 font-mono text-xs text-emerald-400 overflow-x-auto">
          <pre>{JSON.stringify(ioc, null, 2)}</pre>
        </div>
      )}

      {/* AI Evidence Explanation Modal */}
      <AIExplanationModal
        isOpen={explanationModalOpen}
        onClose={() => setExplanationModalOpen(false)}
        explanation={explanationData}
        iocValue={ioc.value}
      />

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
