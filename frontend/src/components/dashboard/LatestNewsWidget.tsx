import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Newspaper, ExternalLink, ArrowRight, Calendar, AlertTriangle, Users, Bug } from 'lucide-react';
import { getNews } from '../../services/api';
import { NewsArticle } from '../../types';

export const LatestNewsWidget: React.FC = () => {
  const [articles, setArticles] = useState<NewsArticle[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getNews({ limit: 5 })
      .then((res) => setArticles(res.articles || []))
      .catch((err) => console.warn('Failed to load dashboard news widget:', err))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="bg-slate-900/80 border border-slate-800/80 rounded-2xl p-5 space-y-4 shadow-lg">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <div className="p-2 rounded-lg bg-blue-950/80 border border-blue-500/30 text-blue-400">
            <Newspaper className="w-4 h-4" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-100 font-mono tracking-tight">
              Latest CTI News & Advisories
            </h3>
            <p className="text-[11px] text-slate-400 font-mono">Live cybersecurity feeds & advisories</p>
          </div>
        </div>

        <Link
          to="/news"
          className="flex items-center gap-1 text-xs font-mono text-blue-400 hover:text-blue-300 font-medium transition-colors"
        >
          <span>View All</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </Link>
      </div>

      {loading ? (
        <div className="space-y-2">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-16 bg-slate-950/60 border border-slate-800/60 rounded-xl animate-pulse" />
          ))}
        </div>
      ) : articles.length === 0 ? (
        <div className="p-6 text-center text-xs font-mono text-slate-400 bg-slate-950/40 rounded-xl border border-slate-800/60">
          No recent threat advisories cached. Visit the News Hub to sync feeds.
        </div>
      ) : (
        <div className="space-y-2.5">
          {articles.slice(0, 5).map((article) => (
            <div
              key={article.id}
              className="p-3 bg-slate-950/60 border border-slate-800/60 hover:border-blue-500/30 rounded-xl transition-all space-y-1.5 group"
            >
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-blue-400 font-semibold truncate max-w-[200px]">{article.sourceName}</span>
                <span className="text-slate-500 text-[10px]">{new Date(article.publishedAt).toLocaleDateString()}</span>
              </div>

              <Link
                to={`/news/${article.id}`}
                className="text-xs font-semibold text-slate-200 group-hover:text-blue-300 transition-colors line-clamp-1 block"
              >
                {article.title}
              </Link>

              {/* Extracted Entity Pivots */}
              <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                {article.cveIds.slice(0, 2).map((cve) => (
                  <Link
                    key={cve}
                    to={`/cves/${cve}`}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 bg-amber-950/60 border border-amber-500/30 rounded text-[10px] font-mono text-amber-300 hover:bg-amber-900/80"
                  >
                    <AlertTriangle className="w-2.5 h-2.5 text-amber-400" />
                    <span>{cve}</span>
                  </Link>
                ))}

                {article.threatActors.slice(0, 2).map((actor) => (
                  <Link
                    key={actor}
                    to={`/threat-actors/${encodeURIComponent(actor)}`}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 bg-blue-950/60 border border-blue-500/30 rounded text-[10px] font-mono text-blue-300 hover:bg-blue-900/80"
                  >
                    <Users className="w-2.5 h-2.5 text-blue-400" />
                    <span>{actor}</span>
                  </Link>
                ))}

                {article.malwareNames.slice(0, 2).map((malware) => (
                  <Link
                    key={malware}
                    to={`/malware/${encodeURIComponent(malware)}`}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 bg-rose-950/60 border border-rose-500/30 rounded text-[10px] font-mono text-rose-300 hover:bg-rose-900/80"
                  >
                    <Bug className="w-2.5 h-2.5 text-rose-400" />
                    <span>{malware}</span>
                  </Link>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
