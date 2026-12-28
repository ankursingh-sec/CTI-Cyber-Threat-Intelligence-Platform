import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { SearchInput } from '../components/common/SearchInput';
import { Badge } from '../components/common/Badge';
import { Card } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { Modal } from '../components/common/Modal';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { EmptyState } from '../components/common/EmptyState';
import { getTimelineEvents, explainTimeline } from '../services/api';
import { TimelineEvent } from '../types';
import {
  Clock,
  Filter,
  ChevronRight,
  ChevronDown,
  Sparkles,
  Info,
  CheckCircle2,
  ChevronLeft,
} from 'lucide-react';

export const TimelinePage: React.FC = () => {
  const navigate = useNavigate();

  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);

  // Filters & State
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [sourceFilter, setSourceFilter] = useState<string>('ALL');
  const [expandedEvtId, setExpandedEvtId] = useState<string | null>(null);

  // AI Briefing Modal
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiSummary, setAiSummary] = useState<any | null>(null);

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const res = await getTimelineEvents({
          page,
          limit: 20,
          search,
          eventType: categoryFilter !== 'ALL' ? categoryFilter : undefined,
          severity: severityFilter !== 'ALL' ? severityFilter : undefined,
          source: sourceFilter !== 'ALL' ? sourceFilter : undefined,
        });

        setEvents(res.events || []);
        setTotal(res.total || 0);
      } catch (err) {
        console.error('Failed to load timeline:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, [page, search, categoryFilter, severityFilter, sourceFilter]);

  const handleExplainAI = async () => {
    setAiLoading(true);
    try {
      const res = await explainTimeline(undefined, undefined, events);
      if (res) {
        setAiSummary(res);
        setAiModalOpen(true);
      }
    } catch (err) {
      console.error('Failed to generate timeline AI briefing:', err);
    } finally {
      setAiLoading(false);
    }
  };

  const getSourceBadgeColor = (src?: string) => {
    const s = (src || '').toLowerCase();
    if (s.includes('virustotal')) return 'bg-blue-950 text-blue-400 border-blue-800';
    if (s.includes('abuseipdb')) return 'bg-orange-950 text-orange-400 border-orange-800';
    if (s.includes('otx') || s.includes('alienvault')) return 'bg-purple-950 text-purple-400 border-purple-800';
    if (s.includes('nvd') || s.includes('nist')) return 'bg-amber-950 text-amber-400 border-amber-800';
    if (s.includes('mitre')) return 'bg-yellow-950 text-yellow-400 border-yellow-800';
    if (s.includes('correlation')) return 'bg-cyan-950 text-cyan-400 border-cyan-800';
    if (s.includes('gemini') || s.includes('ai')) return 'bg-indigo-950 text-indigo-400 border-indigo-800';
    return 'bg-slate-900 text-slate-300 border-slate-800';
  };

  const handlePivot = (evt: TimelineEvent) => {
    const entity = evt.relatedEntity || evt.entityId;
    const cat = evt.category.toLowerCase();

    if (cat.includes('ioc') || cat.includes('ip') || cat.includes('domain') || cat.includes('url')) {
      navigate(`/ioc/${encodeURIComponent(entity)}`);
    } else if (cat.includes('malware')) {
      navigate(`/malware/${entity.toLowerCase()}`);
    } else if (cat.includes('threat actor')) {
      navigate(`/threat-actors/${entity.toLowerCase()}`);
    } else if (cat.includes('cve')) {
      navigate(`/cve/${entity}`);
    } else if (cat.includes('news')) {
      navigate(`/news/${entity}`);
    } else {
      navigate(`/ioc/${encodeURIComponent(entity)}`);
    }
  };

  const totalPages = Math.ceil(total / 20) || 1;

  return (
    <div className="space-y-6 font-mono text-xs">
      <PageHeader
        title="Chronological Threat Timeline"
        subtitle="Sequence of correlated security events, infrastructure observations, and CTI provider telemetry updates"
        actions={
          <Button
            variant="outline"
            size="sm"
            icon={<Sparkles className="w-4 h-4 text-purple-400" />}
            onClick={handleExplainAI}
            disabled={aiLoading || events.length === 0}
          >
            {aiLoading ? 'Synthesizing Briefing...' : 'Timeline AI Briefing'}
          </Button>
        }
      />

      {/* Search & Filter pills */}
      <div className="flex flex-col sm:flex-row gap-3">
        <SearchInput
          value={search}
          onChange={(val) => {
            setSearch(val);
            setPage(1);
          }}
          placeholder="Filter timeline by keyword, entity name, indicator..."
          className="flex-1"
        />
        <div className="flex flex-wrap gap-2">
          <select
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setPage(1);
            }}
            className="px-3.5 py-2.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="ALL">All Event Types</option>
            <option value="IOC_DISCOVERED">IOC Discovered</option>
            <option value="VIRUSTOTAL_ANALYSIS">VirusTotal Analysis</option>
            <option value="ABUSEIPDB_ANALYSIS">AbuseIPDB Telemetry</option>
            <option value="OTX_INTELLIGENCE">AlienVault OTX</option>
            <option value="NVD_INTELLIGENCE">NIST NVD Advisory</option>
            <option value="RISK_SCORE_UPDATED">Risk Score Updated</option>
            <option value="CORRELATION_DISCOVERED">Correlation Discovered</option>
            <option value="MALWARE_ASSOCIATED">Malware Associated</option>
            <option value="THREAT_ACTOR_ASSOCIATED">Threat Actor Associated</option>
            <option value="NEWS_MENTION">News Mention</option>
            <option value="AI_ASSESSMENT">AI Assessment</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            className="px-3.5 py-2.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      {loading ? (
        <SkeletonLoader type="card" />
      ) : events.length === 0 ? (
        <EmptyState title="No Events Found" description="Try clearing your search terms or filters." />
      ) : (
        <Card>
          <div className="relative pl-6 sm:pl-8 border-l-2 border-slate-800 space-y-8 my-2">
            {events.map((evt) => {
              const isExpanded = expandedEvtId === evt.id;

              return (
                <div key={evt.id} className="relative group">
                  {/* Timeline node dot */}
                  <div
                    className={`absolute -left-[31px] sm:-left-[39px] top-1 w-4 h-4 rounded-full border-2 border-slate-950 transition-all ${
                      evt.severity === 'CRITICAL'
                        ? 'bg-red-500 subtle-glow-red'
                        : evt.severity === 'HIGH'
                        ? 'bg-orange-500 subtle-glow-orange'
                        : evt.severity === 'MEDIUM'
                        ? 'bg-amber-500'
                        : 'bg-blue-500'
                    }`}
                  />

                  <div className="bg-slate-950/80 rounded-xl border border-slate-800/90 p-4 sm:p-5 hover:border-blue-500/40 transition-all space-y-2.5">
                    {/* Header */}
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-slate-400 font-semibold">{evt.date}</span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${getSourceBadgeColor(
                            evt.source
                          )}`}
                        >
                          {evt.source || 'CTI Source'}
                        </span>
                        {evt.confidence && (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-900 border border-slate-800 text-purple-400">
                            Confidence: {evt.confidence}
                          </span>
                        )}
                      </div>
                      <Badge level={evt.severity} size="sm" />
                    </div>

                    <h3 className="text-sm font-extrabold text-slate-100">{evt.title}</h3>
                    <p className="text-xs text-slate-300 leading-relaxed font-sans">{evt.description}</p>

                    {/* Expandable Evidence */}
                    {evt.evidence && (
                      <div>
                        <button
                          onClick={() => setExpandedEvtId(isExpanded ? null : evt.id)}
                          className="flex items-center gap-1 text-[11px] text-blue-400 hover:text-blue-300 font-bold"
                        >
                          <Info className="w-3 h-3" />
                          {isExpanded ? 'Hide Evidence' : 'Inspect Evidence & Provenance'}
                          {isExpanded ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                        </button>

                        {isExpanded && (
                          <div className="mt-2 p-3 bg-slate-900 border border-slate-800 rounded-lg text-slate-200 leading-relaxed font-mono">
                            <span className="text-slate-400 font-bold flex items-center gap-1 mb-1">
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> Evidence Context:
                            </span>
                            <p className="text-xs">{evt.evidence}</p>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Footer */}
                    <div className="pt-2 flex items-center justify-between border-t border-slate-900">
                      <span className="text-slate-400">
                        Target Entity: <span className="text-slate-200 font-bold">{evt.relatedEntity}</span>
                      </span>
                      <button
                        onClick={() => handlePivot(evt)}
                        className="text-blue-400 hover:text-blue-300 font-bold flex items-center gap-1"
                      >
                        Investigate Entity <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Pagination Controls */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between pt-6 mt-6 border-t border-slate-800">
              <span className="text-slate-400">
                Page {page} of {totalPages} ({total} Total Events)
              </span>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page <= 1}
                  onClick={() => setPage(page - 1)}
                  icon={<ChevronLeft className="w-4 h-4" />}
                >
                  Previous
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page >= totalPages}
                  onClick={() => setPage(page + 1)}
                >
                  Next <ChevronRight className="w-4 h-4 ml-1" />
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {/* AI Briefing Modal */}
      {aiModalOpen && aiSummary && (
        <Modal
          isOpen={aiModalOpen}
          onClose={() => setAiModalOpen(false)}
          title="Timeline Sequence Briefing (Gemini AI)"
          maxWidth="lg"
        >
          <div className="space-y-4 py-2 font-mono text-xs text-slate-300">
            <div className="p-4 bg-purple-950/40 border border-purple-800/60 rounded-xl space-y-2">
              <div className="flex items-center gap-2 text-purple-300 font-bold text-sm">
                <Sparkles className="w-4 h-4 text-purple-400" /> Executive Sequence Summary
              </div>
              <p className="text-slate-200 leading-relaxed font-sans">{aiSummary.briefing}</p>
            </div>

            {aiSummary.keyMilestones && aiSummary.keyMilestones.length > 0 && (
              <div className="space-y-2">
                <div className="font-bold text-slate-300 uppercase">Chronological Key Milestones:</div>
                <div className="space-y-1.5">
                  {aiSummary.keyMilestones.map((m: string, i: number) => (
                    <div key={i} className="p-2.5 bg-slate-900 border border-slate-800 rounded-lg text-slate-200 flex items-center gap-2">
                      <span className="w-1.5 h-1.5 rounded-full bg-purple-400" />
                      <span>{m}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {aiSummary.investigationTimelineSummary && (
              <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg space-y-1">
                <div className="font-bold text-slate-400 uppercase">Attack Velocity & Telemetry Analysis:</div>
                <div className="text-slate-300">{aiSummary.investigationTimelineSummary}</div>
              </div>
            )}

            <div className="flex justify-end pt-2">
              <Button variant="outline" size="sm" onClick={() => setAiModalOpen(false)}>
                Close
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};
