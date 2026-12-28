import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Badge } from '../common/Badge';
import { Card } from '../common/Card';
import { ArrowUpRight, FileText, Search, Plus } from 'lucide-react';

interface AnalysisItem {
  id: string;
  indicator: string;
  type: string;
  riskScore?: number;
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  analyzedAt: string;
  analysisCount?: number;
}

interface RecentAnalysesProps {
  items: AnalysisItem[];
  onAnalyzeNew?: () => void;
}

function formatRelativeTime(isoString: string): string {
  if (!isoString) return 'N/A';
  const date = new Date(isoString);
  const now = new Date();
  const diffSeconds = Math.floor((now.getTime() - date.getTime()) / 1000);

  if (isNaN(diffSeconds) || diffSeconds < 5) return 'Just now';
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes}m ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  if (diffDays < 7) return `${diffDays}d ago`;
  return isoString.slice(0, 10);
}

export const RecentAnalyses: React.FC<RecentAnalysesProps> = ({ items, onAnalyzeNew }) => {
  const navigate = useNavigate();

  return (
    <Card
      title="Recently Investigated Indicators"
      subtitle="Live feed of recently scanned threat indicators from database"
      headerAction={
        <div className="flex items-center gap-3">
          {onAnalyzeNew && (
            <button
              onClick={onAnalyzeNew}
              className="px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-mono font-bold flex items-center gap-1 transition-colors shadow-sm"
            >
              <Plus className="w-3.5 h-3.5" /> Analyze New
            </button>
          )}
          <button
            onClick={() => navigate('/ioc')}
            className="text-xs text-blue-400 hover:text-blue-300 font-mono flex items-center gap-1 font-semibold"
          >
            View All <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>
      }
    >
      {items.length === 0 ? (
        <div className="text-center py-8 space-y-3">
          <div className="inline-flex p-3 rounded-full bg-slate-950 text-slate-500 border border-slate-800">
            <Search className="w-5 h-5" />
          </div>
          <p className="text-xs font-mono text-slate-400">
            No investigations yet. Analyze an indicator to populate real-time telemetry.
          </p>
          <button
            onClick={() => navigate('/ioc')}
            className="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-white text-xs font-mono font-bold transition-colors"
          >
            Analyze First IOC
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                <th className="pb-3 font-semibold">IOC / Indicator</th>
                <th className="pb-3 font-semibold">Type</th>
                <th className="pb-3 font-semibold">Risk Level</th>
                <th className="pb-3 font-semibold">Analyzed</th>
                <th className="pb-3 font-semibold text-right">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/50">
              {items.map((item) => (
                <tr
                  key={item.id}
                  onClick={() => navigate(`/ioc/${encodeURIComponent(item.indicator)}`)}
                  className="hover:bg-slate-800/50 cursor-pointer transition-colors group"
                >
                  <td className="py-3 text-slate-100 font-bold truncate max-w-[160px] sm:max-w-[220px]">
                    {item.indicator}
                  </td>
                  <td className="py-3 text-slate-400">
                    <span className="px-2 py-0.5 rounded bg-slate-950 text-slate-300 border border-slate-800 text-[11px]">
                      {item.type}
                    </span>
                  </td>
                  <td className="py-3">
                    <Badge level={item.riskLevel} size="sm" />
                  </td>
                  <td className="py-3 text-slate-400 text-xs">
                    {formatRelativeTime(item.analyzedAt)}
                  </td>
                  <td className="py-3 text-right">
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        navigate(`/ioc/${encodeURIComponent(item.indicator)}`);
                      }}
                      className="inline-flex items-center gap-1 text-[11px] text-blue-400 hover:text-blue-300 font-bold px-2 py-1 rounded bg-slate-950 border border-slate-800 hover:border-blue-500/50 transition-all"
                    >
                      Report <ArrowUpRight className="w-3 h-3" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
};
