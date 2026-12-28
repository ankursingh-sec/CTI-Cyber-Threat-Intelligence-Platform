import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Newspaper,
  RefreshCw,
  Search,
  ExternalLink,
  ShieldAlert,
  Sparkles,
  Tag,
  AlertTriangle,
  Bug,
  Users,
  Grid,
  Calendar,
  X,
  Bot
} from 'lucide-react';
import { getNews, refreshNewsFeeds, getNewsAISummary } from '../services/api';
import { NewsArticle, NewsCategory, NewsAISummaryResponse } from '../types';

const CATEGORY_TABS: { label: string; value: string }[] = [
  { label: 'All Feeds', value: 'ALL' },
  { label: 'Government Advisories', value: 'GOVERNMENT_ADVISORY' },
  { label: 'Vulnerabilities', value: 'VULNERABILITY' },
  { label: 'Ransomware', value: 'RANSOMWARE' },
  { label: 'Malware', value: 'MALWARE' },
  { label: 'Threat Actors', value: 'THREAT_ACTOR' },
  { label: 'Data Breaches', value: 'DATA_BREACH' },
];

const SOURCES_LIST = [
  'ALL',
  'CISA Cybersecurity Advisories',
  'Microsoft Security Response Center',
  'Cisco Talos Intelligence',
  'Palo Alto Networks Unit 42',
  'Google Threat Intelligence',
  'The Hacker News',
  'BleepingComputer News',
  'SecurityWeek Intelligence',
];

export const NewsPage: React.FC = () => {
  const [articles, setArticles] = useState<NewsArticle[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [search, setSearch] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [selectedSource, setSelectedSource] = useState('ALL');
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  // AI Briefing Modal state
  const [activeArticle, setActiveArticle] = useState<NewsArticle | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiSummary, setAiSummary] = useState<NewsAISummaryResponse | null>(null);

  const fetchArticles = async () => {
    setLoading(true);
    try {
      const res = await getNews({
        search,
        category: selectedCategory !== 'ALL' ? selectedCategory : undefined,
        source: selectedSource !== 'ALL' ? selectedSource : undefined,
        limit: 50,
      });
      setArticles(res.articles || []);
    } catch (err) {
      console.error('Failed to load news articles:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchArticles();
  }, [selectedCategory, selectedSource]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchArticles();
  };

  const handleSync = async () => {
    setSyncing(true);
    setSyncMessage(null);
    try {
      const res = await refreshNewsFeeds();
      setSyncMessage(`Sync successful! Processed ${res.totalIngested} items (${res.totalNew} new).`);
      await fetchArticles();
    } catch (err) {
      setSyncMessage('Failed to synchronize news feeds. Please try again.');
    } finally {
      setSyncing(false);
      setTimeout(() => setSyncMessage(null), 5000);
    }
  };

  const handleOpenAiBriefing = async (article: NewsArticle) => {
    setActiveArticle(article);
    setAiSummary(null);
    setAiLoading(true);
    try {
      const res = await getNewsAISummary(article.id);
      setAiSummary(res);
    } catch (err) {
      console.error('Failed to fetch AI summary:', err);
    } finally {
      setAiLoading(false);
    }
  };

  const formatCategoryPill = (category: NewsCategory) => {
    switch (category) {
      case 'GOVERNMENT_ADVISORY':
        return 'bg-purple-950/70 text-purple-400 border-purple-500/40';
      case 'VULNERABILITY':
        return 'bg-amber-950/70 text-amber-400 border-amber-500/40';
      case 'RANSOMWARE':
        return 'bg-red-950/70 text-red-400 border-red-500/40';
      case 'MALWARE':
        return 'bg-rose-950/70 text-rose-400 border-rose-500/40';
      case 'THREAT_ACTOR':
        return 'bg-blue-950/70 text-blue-400 border-blue-500/40';
      case 'DATA_BREACH':
        return 'bg-orange-950/70 text-orange-400 border-orange-500/40';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700';
    }
  };

  return (
    <div className="space-y-6 pb-12">
      {/* Top Banner Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 bg-slate-900/90 border border-slate-800 rounded-2xl relative overflow-hidden shadow-xl">
        <div className="absolute top-0 right-0 w-96 h-96 bg-blue-600/10 rounded-full blur-3xl -mr-20 -mt-20 pointer-events-none" />
        <div className="relative z-10 space-y-1">
          <div className="flex items-center gap-2 text-blue-400 text-xs font-mono font-semibold tracking-wider uppercase">
            <Newspaper className="w-4 h-4" />
            <span>Cybersecurity News Intelligence Hub</span>
          </div>
          <h1 className="text-2xl md:text-3xl font-bold text-slate-100 font-mono tracking-tight">
            Threat News & Advisories
          </h1>
          <p className="text-sm text-slate-400 max-w-2xl">
            Real-time cyber threat advisories, vendor disclosures, zero-day alerts, and ransomware intelligence parsed directly from verified CTI feeds.
          </p>
        </div>

        <button
          onClick={handleSync}
          disabled={syncing}
          className="relative z-10 flex items-center justify-center gap-2 px-5 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white font-medium rounded-xl transition-all shadow-lg shadow-blue-950/50 shrink-0"
        >
          <RefreshCw className={`w-4 h-4 ${syncing ? 'animate-spin' : ''}`} />
          <span>{syncing ? 'Syncing Feeds...' : 'Sync Feeds Now'}</span>
        </button>
      </div>

      {syncMessage && (
        <div className="p-4 bg-blue-950/40 border border-blue-500/30 rounded-xl text-blue-300 text-sm font-mono flex items-center gap-3 animate-fade-in">
          <Sparkles className="w-4 h-4 text-blue-400 shrink-0" />
          <span>{syncMessage}</span>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <form onSubmit={handleSearchSubmit} className="flex-1 relative">
            <Search className="w-4 h-4 absolute left-3.5 top-3.5 text-slate-400" />
            <input
              type="text"
              placeholder="Search threat news by keyword, CVE-ID, threat actor, malware..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-slate-900 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-blue-500 transition-all font-mono"
            />
          </form>

          <select
            value={selectedSource}
            onChange={(e) => setSelectedSource(e.target.value)}
            className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 text-sm text-slate-200 font-mono focus:outline-none focus:border-blue-500 transition-all shrink-0"
          >
            {SOURCES_LIST.map((source) => (
              <option key={source} value={source}>
                {source === 'ALL' ? 'All CTI Feed Sources' : source}
              </option>
            ))}
          </select>
        </div>

        {/* Category Filter Tabs */}
        <div className="flex items-center gap-2 overflow-x-auto pb-2 scrollbar-none">
          {CATEGORY_TABS.map((tab) => (
            <button
              key={tab.value}
              onClick={() => setSelectedCategory(tab.value)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium whitespace-nowrap transition-all border ${
                selectedCategory === tab.value
                  ? 'bg-blue-600/20 border-blue-500/50 text-blue-300 font-semibold'
                  : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Articles List */}
      {loading ? (
        <div className="grid grid-cols-1 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-36 bg-slate-900/60 border border-slate-800/80 rounded-xl animate-pulse" />
          ))}
        </div>
      ) : articles.length === 0 ? (
        <div className="p-12 text-center bg-slate-900/50 border border-slate-800 rounded-2xl space-y-3">
          <Newspaper className="w-10 h-10 text-slate-500 mx-auto" />
          <h3 className="text-base font-semibold text-slate-200 font-mono">No Threat News Found</h3>
          <p className="text-sm text-slate-400 max-w-md mx-auto">
            No threat news articles match your criteria. Click "Sync Feeds Now" above to pull live CTI advisories.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {articles.map((article) => (
            <div
              key={article.id}
              className="p-5 bg-slate-900/80 border border-slate-800/80 hover:border-blue-500/40 rounded-xl transition-all space-y-3 relative group"
            >
              <div className="flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono font-semibold text-blue-400">{article.sourceName}</span>
                  <span className="text-slate-600">•</span>
                  <span className={`px-2 py-0.5 rounded text-[11px] font-mono border ${formatCategoryPill(article.category)}`}>
                    {article.category.replace('_', ' ')}
                  </span>
                </div>

                <div className="flex items-center gap-1.5 text-slate-400 font-mono text-[11px]">
                  <Calendar className="w-3.5 h-3.5" />
                  <span>{new Date(article.publishedAt).toLocaleDateString()}</span>
                </div>
              </div>

              <div>
                <Link
                  to={`/news/${article.id}`}
                  className="text-base font-bold text-slate-100 group-hover:text-blue-400 transition-colors line-clamp-2"
                >
                  {article.title}
                </Link>
                <p className="text-xs text-slate-400 mt-1.5 line-clamp-2 font-normal leading-relaxed">
                  {article.summary}
                </p>
              </div>

              {/* Extracted Entities Pivots */}
              <div className="flex items-center gap-2 flex-wrap pt-1">
                {article.cveIds.map((cve) => (
                  <Link
                    key={cve}
                    to={`/cves/${cve}`}
                    className="flex items-center gap-1 px-2 py-0.5 bg-amber-950/60 border border-amber-500/30 rounded text-[11px] font-mono text-amber-300 hover:bg-amber-900/70 transition-all"
                  >
                    <AlertTriangle className="w-3 h-3 text-amber-400" />
                    <span>{cve}</span>
                  </Link>
                ))}

                {article.threatActors.map((actor) => (
                  <Link
                    key={actor}
                    to={`/threat-actors/${encodeURIComponent(actor)}`}
                    className="flex items-center gap-1 px-2 py-0.5 bg-blue-950/60 border border-blue-500/30 rounded text-[11px] font-mono text-blue-300 hover:bg-blue-900/70 transition-all"
                  >
                    <Users className="w-3 h-3 text-blue-400" />
                    <span>{actor}</span>
                  </Link>
                ))}

                {article.malwareNames.map((malware) => (
                  <Link
                    key={malware}
                    to={`/malware/${encodeURIComponent(malware)}`}
                    className="flex items-center gap-1 px-2 py-0.5 bg-rose-950/60 border border-rose-500/30 rounded text-[11px] font-mono text-rose-300 hover:bg-rose-900/70 transition-all"
                  >
                    <Bug className="w-3 h-3 text-rose-400" />
                    <span>{malware}</span>
                  </Link>
                ))}

                {article.mitreTechniques.map((tech) => (
                  <Link
                    key={tech}
                    to={`/mitre/${tech}`}
                    className="flex items-center gap-1 px-2 py-0.5 bg-purple-950/60 border border-purple-500/30 rounded text-[11px] font-mono text-purple-300 hover:bg-purple-900/70 transition-all"
                  >
                    <Grid className="w-3 h-3 text-purple-400" />
                    <span>{tech}</span>
                  </Link>
                ))}
              </div>

              {/* Action Bar */}
              <div className="flex items-center justify-between border-t border-slate-800/60 pt-3 text-xs">
                <button
                  onClick={() => handleOpenAiBriefing(article)}
                  className="flex items-center gap-1.5 text-blue-400 hover:text-blue-300 font-mono font-medium transition-colors"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Generate AI SOC Briefing</span>
                </button>

                <a
                  href={article.canonicalUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-1 text-slate-400 hover:text-slate-200 font-mono transition-colors"
                >
                  <span>Read Original Advisory</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* AI SOC Briefing Modal */}
      {activeArticle && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-6 shadow-2xl relative">
            <button
              onClick={() => setActiveArticle(null)}
              className="absolute top-5 right-5 p-1 rounded-lg bg-slate-800 text-slate-400 hover:text-slate-200"
            >
              <X className="w-5 h-5" />
            </button>

            <div className="space-y-1 pr-8">
              <div className="flex items-center gap-2 text-xs font-mono font-semibold text-blue-400 uppercase">
                <Bot className="w-4 h-4 text-blue-400" />
                <span>AI SOC Threat Briefing</span>
              </div>
              <h3 className="text-lg font-bold text-slate-100">{activeArticle.title}</h3>
              <p className="text-xs text-slate-400 font-mono">{activeArticle.sourceName}</p>
            </div>

            {aiLoading ? (
              <div className="p-8 text-center space-y-3">
                <Sparkles className="w-8 h-8 text-blue-400 animate-spin mx-auto" />
                <p className="text-sm font-mono text-slate-300">Generating AI Executive Briefing via Gemini...</p>
              </div>
            ) : aiSummary ? (
              <div className="space-y-4 text-xs font-mono">
                {/* Executive Briefing */}
                <div className="p-4 bg-blue-950/30 border border-blue-500/30 rounded-xl space-y-1">
                  <span className="text-blue-400 font-bold uppercase text-[10px]">Executive Summary</span>
                  <p className="text-slate-200 text-sm font-normal leading-relaxed">{aiSummary.briefing}</p>
                </div>

                {/* Key Takeaways */}
                {aiSummary.keyTakeaways && (
                  <div className="space-y-2">
                    <span className="text-slate-300 font-bold uppercase text-[10px]">Key Intelligence Takeaways</span>
                    <ul className="space-y-1.5 pl-4 list-disc text-slate-300">
                      {aiSummary.keyTakeaways.map((takeaway, i) => (
                        <li key={i}>{takeaway}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Impact Assessment */}
                {aiSummary.impactAssessment && (
                  <div className="p-3 bg-amber-950/30 border border-amber-500/30 rounded-xl space-y-1">
                    <span className="text-amber-400 font-bold uppercase text-[10px]">Enterprise Risk Assessment</span>
                    <p className="text-slate-300 font-normal">{aiSummary.impactAssessment}</p>
                  </div>
                )}

                {/* Recommended Actions */}
                {aiSummary.recommendedActions && (
                  <div className="space-y-2">
                    <span className="text-emerald-400 font-bold uppercase text-[10px]">Recommended Analyst Actions</span>
                    <div className="space-y-1.5">
                      {aiSummary.recommendedActions.map((action, i) => (
                        <div key={i} className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg text-slate-200 flex items-start gap-2">
                          <ShieldAlert className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                          <span>{action}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-400 font-mono">Failed to generate AI briefing.</p>
            )}

            <div className="pt-2 border-t border-slate-800 flex justify-end">
              <button
                onClick={() => setActiveArticle(null)}
                className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-semibold rounded-lg"
              >
                Close Briefing
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
