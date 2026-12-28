import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { SearchInput } from '../components/common/SearchInput';
import { Badge } from '../components/common/Badge';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { EmptyState } from '../components/common/EmptyState';
import { getCVEs } from '../services/api';
import { CVE } from '../types';
import { AlertTriangle, ShieldAlert, CheckCircle2, ArrowRight } from 'lucide-react';

export const CVEsPage: React.FC = () => {
  const navigate = useNavigate();
  const [cveList, setCveList] = useState<CVE[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const data = await getCVEs();
        setCveList(data);
      } catch (err) {
        console.error('Failed to load CVE database:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  const filteredCVEs = cveList.filter((cve) => {
    const matchesSearch =
      cve.id.toLowerCase().includes(search.toLowerCase()) ||
      cve.description.toLowerCase().includes(search.toLowerCase()) ||
      cve.affectedProducts.some((p) => p.toLowerCase().includes(search.toLowerCase()));
    const matchesSeverity =
      severityFilter === 'ALL' || cve.severity.toUpperCase() === severityFilter.toUpperCase();
    return matchesSearch && matchesSeverity;
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="CVE Vulnerability Explorer"
        subtitle="Common Vulnerabilities and Exposures database with CISA KEV integration"
      />

      {/* Filter controls */}
      <div className="flex flex-col sm:flex-row gap-3">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search CVE ID (e.g. CVE-2024-3094), software, product..."
          className="flex-1"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter vulnerabilities by CVSS severity rating"
          className="px-3.5 py-2.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical (9.0 - 10.0)</option>
          <option value="HIGH">High (7.0 - 8.9)</option>
          <option value="MEDIUM">Medium (4.0 - 6.9)</option>
        </select>
      </div>

      {loading ? (
        <SkeletonLoader type="card" />
      ) : filteredCVEs.length === 0 ? (
        <EmptyState title="No Vulnerabilities Found" description="Try searching for another CVE ID or software product." />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredCVEs.map((cve) => (
            <div
              key={cve.id}
              onClick={() => navigate(`/cves/${cve.id}`)}
              className="bg-slate-900/90 rounded-xl border border-slate-800 p-5 hover:border-amber-500/40 cursor-pointer transition-all space-y-4 flex flex-col justify-between group subtle-glow"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400" />
                    <h3 className="text-base font-bold font-mono text-slate-100 group-hover:text-amber-400 transition-colors">
                      {cve.id}
                    </h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono font-bold text-amber-400 bg-amber-950 px-2 py-0.5 rounded border border-amber-800">
                      CVSS {cve.cvssScore}
                    </span>
                    <Badge level={cve.severity} size="sm" />
                  </div>
                </div>

                <p className="text-xs text-slate-300 line-clamp-2 leading-relaxed">
                  {cve.description}
                </p>
              </div>

              <div className="pt-3 border-t border-slate-800/80 space-y-2 text-xs font-mono">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5 text-[11px]">
                    {cve.cisaKev ? (
                      <span className="px-2 py-0.5 rounded bg-red-950 text-red-400 border border-red-800 font-bold">
                        CISA KEV
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded bg-slate-950 text-slate-400 border border-slate-800">
                        NVD Standard
                      </span>
                    )}
                    {cve.wildExploitation && (
                      <span className="px-2 py-0.5 rounded bg-orange-950 text-orange-400 border border-orange-800 font-bold">
                        Exploited in Wild
                      </span>
                    )}
                  </div>
                  <span className="text-slate-400 text-[11px]">Published: {cve.publishedDate}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
