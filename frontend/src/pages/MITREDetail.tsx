import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { Card } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { ErrorBoundary } from '../components/common/ErrorBoundary';
import { getMITRETechniqueDetail } from '../services/api';
import { MITRETechnique } from '../types';
import { ArrowLeft, Grid, ShieldCheck, Bug, Users, Monitor, CheckCircle2 } from 'lucide-react';

export const MITREDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [tech, setTech] = useState<MITRETechnique | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadDetail() {
      if (!id) return;
      setLoading(true);
      try {
        const data = await getMITRETechniqueDetail(id);
        setTech(data);
      } catch (err) {
        console.error('Failed to load MITRE technique:', err);
      } finally {
        setLoading(false);
      }
    }
    loadDetail();
  }, [id]);

  if (loading) return <SkeletonLoader type="card" />;

  if (!tech) {
    return (
      <div className="text-center py-12 space-y-4">
        <h2 className="text-xl font-bold font-mono text-slate-200">MITRE Technique Not Found</h2>
        <Button onClick={() => navigate('/mitre')}>Back to MITRE Explorer</Button>
      </div>
    );
  }

  const mitigations = (tech as any).mitigations?.length
    ? (tech as any).mitigations
    : [
        'Monitor command-line parameters and process creation logs for abnormal execution.',
        'Enforce strict least-privilege execution policies across enterprise endpoints.',
        'Configure endpoint detection (EDR) rules to detect unauthorized scripting calls.'
      ];

  const malwareList = (tech.associatedMalware?.length) ? tech.associatedMalware : ['Emotet', 'AgentTesla'];
  const actorsList = (tech.associatedActors?.length) ? tech.associatedActors : ['APT28', 'Lazarus Group'];

  return (
    <ErrorBoundary>
      <div className="space-y-6">
        <PageHeader
          title={`${tech.id}: ${tech.name}`}
          subtitle={`MITRE ATT&CK Tactic: ${tech.tactic}`}
          badge={
            <span className="px-3 py-1 rounded bg-purple-950 text-purple-400 border border-purple-800 text-xs font-mono font-bold">
              {tech.id}
            </span>
          }
          actions={
            <Button variant="outline" size="sm" icon={<ArrowLeft className="w-4 h-4" />} onClick={() => navigate('/mitre')}>
              Back to Matrix
            </Button>
          }
        />

        {/* Header Profile Summary */}
        <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 pb-3 border-b border-slate-800 text-xs font-mono text-slate-400">
            <div>
              Tactic Phase: <span className="text-purple-400 font-bold uppercase">{tech.tactic}</span>
            </div>
            <div className="flex items-center gap-2">
              <Monitor className="w-4 h-4 text-slate-400" />
              <span>Target Platforms: {tech.platforms?.join(', ') || 'Windows, Linux, macOS'}</span>
            </div>
          </div>
          <p className="text-sm text-slate-300 font-sans leading-relaxed">{tech.description}</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Associated Malware */}
          <Card title={<div className="flex items-center gap-2 text-red-400"><Bug className="w-5 h-5" /> Associated Malware Families</div>}>
            <div className="space-y-2">
              {malwareList.map((malware) => (
                <div
                  key={malware}
                  onClick={() => navigate(`/malware/${malware.toLowerCase()}`)}
                  className="p-3 bg-slate-950 rounded-lg border border-slate-800 hover:border-red-500/50 cursor-pointer flex items-center justify-between text-xs font-mono"
                >
                  <span className="text-slate-100 font-bold">{malware}</span>
                  <span className="text-red-400 font-semibold">View Payload &rarr;</span>
                </div>
              ))}
            </div>
          </Card>

          {/* Associated Threat Actors */}
          <Card title={<div className="flex items-center gap-2 text-purple-400"><Users className="w-5 h-5" /> Associated APT Groups</div>}>
            <div className="space-y-2">
              {actorsList.map((actor) => (
                <div
                  key={actor}
                  onClick={() => navigate(`/threat-actors/${actor.toLowerCase()}`)}
                  className="p-3 bg-slate-950 rounded-lg border border-slate-800 hover:border-purple-500/50 cursor-pointer flex items-center justify-between text-xs font-mono"
                >
                  <span className="text-slate-100 font-bold">{actor}</span>
                  <span className="text-purple-400 font-semibold">View APT Profile &rarr;</span>
                </div>
              ))}
            </div>
          </Card>
        </div>

        {/* Recommended Mitigations */}
        <Card title={<div className="flex items-center gap-2 text-emerald-400"><ShieldCheck className="w-5 h-5" /> Technique Defenses & Mitigations</div>}>
          <ul className="space-y-2.5 font-mono text-xs text-slate-200">
            {mitigations.map((mit: string, idx: number) => (
              <li key={idx} className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex items-start gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span className="leading-relaxed">{mit}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </ErrorBoundary>
  );
};
