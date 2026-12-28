import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { SearchInput } from '../components/common/SearchInput';
import { Badge } from '../components/common/Badge';
import { Card } from '../components/common/Card';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { EmptyState } from '../components/common/EmptyState';
import { getThreatActors } from '../services/api';
import { ThreatActor } from '../types';
import { Users, Globe, ArrowRight, ShieldAlert } from 'lucide-react';

export const ThreatActors: React.FC = () => {
  const navigate = useNavigate();
  const [actors, setActors] = useState<ThreatActor[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');

  useEffect(() => {
    async function loadActors() {
      setLoading(true);
      try {
        const data = await getThreatActors();
        setActors(data);
      } catch (err) {
        console.error('Failed to load threat actors:', err);
      } finally {
        setLoading(false);
      }
    }
    loadActors();
  }, []);

  const filteredActors = actors.filter((actor) => {
    const matchesSearch =
      actor.name.toLowerCase().includes(search.toLowerCase()) ||
      actor.aliases.some((a) => a.toLowerCase().includes(search.toLowerCase())) ||
      actor.origin.toLowerCase().includes(search.toLowerCase()) ||
      actor.motivation.toLowerCase().includes(search.toLowerCase());
    const matchesSeverity =
      severityFilter === 'ALL' || actor.severity.toUpperCase() === severityFilter.toUpperCase();
    return matchesSearch && matchesSeverity;
  });

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Actors & APT Groups"
        subtitle="Profiles of state-sponsored cyber espionage and organized cybercrime syndicates"
      />

      {/* Filter Bar */}
      <div className="flex flex-col sm:flex-row gap-3">
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search actor name, alias, origin, motivation..."
          className="flex-1"
        />
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Filter threat actors by severity level"
          className="px-3.5 py-2.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical Severity</option>
          <option value="HIGH">High Severity</option>
          <option value="MEDIUM">Medium Severity</option>
        </select>
      </div>

      {loading ? (
        <SkeletonLoader type="card" />
      ) : filteredActors.length === 0 ? (
        <EmptyState title="No Threat Actors Found" description="Try adjusting your search terms or severity filter." />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filteredActors.map((actor) => (
            <div
              key={actor.id}
              onClick={() => navigate(`/threat-actors/${actor.id}`)}
              className="bg-slate-900/90 rounded-xl border border-slate-800 p-5 hover:border-blue-500/40 cursor-pointer transition-all space-y-4 flex flex-col justify-between group subtle-glow"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Users className="w-4 h-4 text-purple-400" />
                    <h3 className="text-base font-bold font-mono text-slate-100 group-hover:text-blue-400 transition-colors">
                      {actor.name}
                    </h3>
                  </div>
                  <Badge level={actor.severity} size="sm" />
                </div>

                <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
                  <Globe className="w-3.5 h-3.5 text-slate-500" /> Origin: {actor.origin}
                </div>

                <p className="text-xs text-slate-300 line-clamp-2 leading-relaxed">
                  {actor.description}
                </p>
              </div>

              <div className="pt-3 border-t border-slate-800/80 space-y-2">
                <div className="flex flex-wrap gap-1">
                  {actor.aliases.slice(0, 3).map((alias) => (
                    <span
                      key={alias}
                      className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 text-slate-400 border border-slate-800"
                    >
                      {alias}
                    </span>
                  ))}
                </div>
                <div className="flex items-center justify-between text-xs font-mono text-slate-400 pt-1">
                  <span>Motivation:</span>
                  <span className="text-slate-200 font-semibold truncate max-w-[150px]">{actor.motivation}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
