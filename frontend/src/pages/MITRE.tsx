import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { SearchInput } from '../components/common/SearchInput';
import { Card } from '../components/common/Card';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { ErrorBoundary } from '../components/common/ErrorBoundary';
import { getMITRETechniques } from '../services/api';
import { MITRETechnique, MITRETactic } from '../types';
import { Grid, ArrowRight, Layers } from 'lucide-react';

const allTactics: MITRETactic[] = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact'
];

export const MITREPage: React.FC = () => {
  const navigate = useNavigate();
  const [techniques, setTechniques] = useState<MITRETechnique[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [selectedTactic, setSelectedTactic] = useState<string>('ALL');

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const data = await getMITRETechniques();
        setTechniques(Array.isArray(data) ? data : []);
      } catch (err) {
        console.error('Failed to load MITRE matrix:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  const filteredTechniques = techniques.filter((t) => {
    if (!t) return false;
    const searchLower = search.toLowerCase();
    const matchesSearch =
      (t.id || '').toLowerCase().includes(searchLower) ||
      (t.name || '').toLowerCase().includes(searchLower) ||
      (t.description || '').toLowerCase().includes(searchLower);
    const matchesTactic = selectedTactic === 'ALL' || t.tactic === selectedTactic;
    return matchesSearch && matchesTactic;
  });

  return (
    <ErrorBoundary>
      <div className="space-y-6">
        <PageHeader
          title="MITRE ATT&CK Matrix Explorer"
          subtitle="Enterprise tactics, techniques, and procedures (TTPs) mapping"
        />

        {/* Search and Tactic selector */}
        <div className="flex flex-col sm:flex-row gap-3">
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search technique ID (e.g. T1059), technique name, keyword..."
            className="flex-1"
          />
          <select
            value={selectedTactic}
            onChange={(e) => setSelectedTactic(e.target.value)}
            aria-label="Filter techniques by MITRE ATT&CK tactic category"
            className="px-3.5 py-2.5 bg-slate-950/80 border border-slate-800 rounded-lg text-xs font-mono text-slate-200 focus:outline-none focus:border-blue-500"
          >
            <option value="ALL">All Tactics (14)</option>
            {allTactics.map((tactic) => (
              <option key={tactic} value={tactic}>{tactic}</option>
            ))}
          </select>
        </div>

        {loading ? (
          <SkeletonLoader type="card" />
        ) : (
          <div className="space-y-6">
            {/* Tactic Matrix Grid Overview */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredTechniques.map((tech) => (
                <div
                  key={tech.id || tech.name}
                  onClick={() => navigate(`/mitre/${tech.id}`)}
                  className="bg-slate-900/90 rounded-xl border border-slate-800 p-5 hover:border-purple-500/50 cursor-pointer transition-all space-y-3 group subtle-glow"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono font-bold text-purple-400 bg-purple-950/80 px-2.5 py-1 rounded border border-purple-900">
                      {tech.id}
                    </span>
                    <span className="text-[11px] font-mono text-slate-400 font-semibold">{tech.tactic || 'Execution'}</span>
                  </div>

                  <h3 className="text-sm font-bold font-mono text-slate-100 group-hover:text-purple-400 transition-colors">
                    {tech.name}
                  </h3>

                  <p className="text-xs text-slate-300 line-clamp-2 leading-relaxed font-sans">
                    {tech.description}
                  </p>

                  <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
                    <span>{tech.associatedMalware?.length || 0} Malware families</span>
                    <ArrowRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-purple-400 group-hover:translate-x-1 transition-all" />
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </ErrorBoundary>
  );
};
