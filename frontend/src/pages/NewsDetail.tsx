import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import {
  Newspaper,
  ArrowLeft,
  ExternalLink,
  Calendar,
  Sparkles,
  AlertTriangle,
  Users,
  Bug,
  Grid,
  Bot,
  ShieldCheck
} from 'lucide-react';
import { getNewsDetail, getNewsAISummary } from '../services/api';
import { RelationshipGraph } from '../components/ioc/RelationshipGraph';
import { InvestigationTimeline } from '../components/timeline/InvestigationTimeline';
import { NewsArticle, NewsAISummaryResponse } from '../types';

export const NewsDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [article, setArticle] = useState<NewsArticle | null>(null);
  const [loading, setLoading] = useState(true);
  const [aiSummary, setAiSummary] = useState<NewsAISummaryResponse | null>(null);
  const [aiLoading, setAiLoading] = useState(false);

  useEffect(() => {
    if (id) {
      setLoading(true);
      getNewsDetail(id)
        .then((res) => setArticle(res))
        .finally(() => setLoading(false));
    }
  }, [id]);

  const handleGenerateAiBriefing = async () => {
    if (!id) return;
    setAiLoading(true);
    try {
      const res = await getNewsAISummary(id);
      setAiSummary(res);
    } catch (err) {
      console.error(err);
    } finally {
      setAiLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="p-8 text-center space-y-4">
        <Newspaper className="w-8 h-8 text-blue-400 animate-spin mx-auto" />
        <p className="text-sm font-mono text-slate-400">Loading CTI News Advisory Details...</p>
      </div>
    );
  }

  if (!article) {
    return (
      <div className="p-12 text-center space-y-4 bg-slate-900/60 border border-slate-800 rounded-2xl">
        <Newspaper className="w-10 h-10 text-slate-500 mx-auto" />
        <h2 className="text-lg font-bold text-slate-200 font-mono">Article Not Found</h2>
        <Link to="/news" className="inline-flex items-center gap-2 text-sm text-blue-400 hover:text-blue-300 font-mono">
          <ArrowLeft className="w-4 h-4" />
          <span>Return to Threat News Hub</span>
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-6 pb-12">
      {/* Top Header Navigation */}
      <div>
        <Link
          to="/news"
          className="inline-flex items-center gap-2 text-xs font-mono font-medium text-slate-400 hover:text-slate-200 transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Cybersecurity News Intelligence</span>
        </Link>
      </div>

      {/* Main Advisory Box */}
      <div className="p-6 bg-slate-900/90 border border-slate-800 rounded-2xl space-y-4 shadow-xl">
        <div className="flex items-center justify-between gap-4 flex-wrap text-xs font-mono">
          <div className="flex items-center gap-2">
            <span className="px-2.5 py-1 bg-blue-950/80 border border-blue-500/40 text-blue-300 rounded font-semibold">
              {article.sourceName}
            </span>
            <span className="px-2.5 py-1 bg-purple-950/80 border border-purple-500/40 text-purple-300 rounded">
              {article.category.replace('_', ' ')}
            </span>
          </div>

          <div className="flex items-center gap-2 text-slate-400">
            <Calendar className="w-3.5 h-3.5" />
            <span>Published {new Date(article.publishedAt).toLocaleString()}</span>
          </div>
        </div>

        <h1 className="text-2xl md:text-3xl font-bold text-slate-100 font-mono leading-tight">
          {article.title}
        </h1>

        <p className="text-sm text-slate-300 font-sans leading-relaxed border-l-2 border-blue-500/60 pl-4 py-1 bg-blue-950/20 rounded-r-lg">
          {article.summary}
        </p>

        {/* Entity Pivot Badges */}
        <div className="flex items-center gap-2 flex-wrap pt-2">
          {article.cveIds.map((cve) => (
            <Link
              key={cve}
              to={`/cves/${cve}`}
              className="flex items-center gap-1 px-3 py-1 bg-amber-950/70 border border-amber-500/40 rounded-lg text-xs font-mono text-amber-300 hover:bg-amber-900/80 transition-all"
            >
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              <span>{cve}</span>
            </Link>
          ))}

          {article.threatActors.map((actor) => (
            <Link
              key={actor}
              to={`/threat-actors/${encodeURIComponent(actor)}`}
              className="flex items-center gap-1 px-3 py-1 bg-blue-950/70 border border-blue-500/40 rounded-lg text-xs font-mono text-blue-300 hover:bg-blue-900/80 transition-all"
            >
              <Users className="w-3.5 h-3.5 text-blue-400" />
              <span>{actor}</span>
            </Link>
          ))}

          {article.malwareNames.map((malware) => (
            <Link
              key={malware}
              to={`/malware/${encodeURIComponent(malware)}`}
              className="flex items-center gap-1 px-3 py-1 bg-rose-950/70 border border-rose-500/40 rounded-lg text-xs font-mono text-rose-300 hover:bg-rose-900/80 transition-all"
            >
              <Bug className="w-3.5 h-3.5 text-rose-400" />
              <span>{malware}</span>
            </Link>
          ))}

          {article.mitreTechniques.map((tech) => (
            <Link
              key={tech}
              to={`/mitre/${tech}`}
              className="flex items-center gap-1 px-3 py-1 bg-purple-950/70 border border-purple-500/40 rounded-lg text-xs font-mono text-purple-300 hover:bg-purple-900/80 transition-all"
            >
              <Grid className="w-3.5 h-3.5 text-purple-400" />
              <span>{tech}</span>
            </Link>
          ))}
        </div>

        <div className="flex items-center justify-between border-t border-slate-800/80 pt-4 text-xs font-mono">
          <button
            onClick={handleGenerateAiBriefing}
            disabled={aiLoading}
            className="flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg font-medium transition-all shadow-md"
          >
            <Sparkles className={`w-4 h-4 ${aiLoading ? 'animate-spin' : ''}`} />
            <span>{aiLoading ? 'Analyzing via Gemini...' : 'Generate AI Threat Briefing'}</span>
          </button>

          <a
            href={article.canonicalUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1.5 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg transition-all"
          >
            <span>Open Original Source</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {/* AI Briefing Card */}
      {aiSummary && (
        <div className="p-6 bg-slate-900/90 border border-blue-500/40 rounded-2xl space-y-4 shadow-xl">
          <div className="flex items-center gap-2 text-blue-400 font-mono font-bold text-xs uppercase">
            <Bot className="w-4 h-4" />
            <span>AI Executive Threat Briefing</span>
          </div>

          <p className="text-sm text-slate-200 font-mono leading-relaxed">{aiSummary.briefing}</p>

          {aiSummary.keyTakeaways && (
            <div className="space-y-2">
              <span className="text-slate-400 font-mono text-xs uppercase font-bold">Key Intelligence Findings</span>
              <ul className="space-y-1.5 pl-4 list-disc text-xs font-mono text-slate-300">
                {aiSummary.keyTakeaways.map((t, i) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            </div>
          )}

          {aiSummary.recommendedActions && (
            <div className="space-y-2 pt-2 border-t border-slate-800">
              <span className="text-emerald-400 font-mono text-xs uppercase font-bold">Recommended SOC Actions</span>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {aiSummary.recommendedActions.map((action, i) => (
                  <div key={i} className="p-3 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-slate-300 flex items-start gap-2">
                    <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>{action}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Full Article Content */}
      {article.content && (
        <div className="p-6 bg-slate-900/80 border border-slate-800 rounded-2xl space-y-3">
          <h3 className="text-sm font-mono font-bold text-slate-300 uppercase tracking-wider">Advisory Content Preview</h3>
          <p className="text-xs text-slate-400 font-mono leading-relaxed whitespace-pre-wrap">{article.content}</p>
        </div>
      )}

      {/* Advanced CTI Relationship Graph */}
      <RelationshipGraph entityType="NEWS" entityId={article.id} />

      {/* Chronological Threat Timeline */}
      <InvestigationTimeline entityType="NEWS" entityId={article.id} />
    </div>
  );
};
