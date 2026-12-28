import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { Button } from '../components/common/Button';
import { Card } from '../components/common/Card';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { getMITRETechniqueDetail } from '../services/api';
import { RelationshipGraph } from '../components/ioc/RelationshipGraph';
import { ArrowLeft, ExternalLink, Shield, Cpu, Users, Layers, Grid } from 'lucide-react';

export const MitreTechniqueDetails: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [technique, setTechnique] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadData() {
      if (!id) return;
      setLoading(true);
      try {
        const data = await getMITRETechniqueDetail(decodeURIComponent(id));
        setTechnique(data);
      } catch (err) {
        console.error('Failed to fetch MITRE technique details:', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, [id]);

  if (loading) {
    return (
      <div className="space-y-6">
        <SkeletonLoader type="card" />
        <SkeletonLoader type="card" />
      </div>
    );
  }

  if (!technique) {
    return (
      <div className="text-center py-12 space-y-4">
        <h2 className="text-xl font-bold font-mono text-slate-200">MITRE ATT&CK Technique Not Found</h2>
        <Button onClick={() => navigate('/mitre')}>Return to MITRE Matrix</Button>
      </div>
    );
  }

  const externalId = technique.externalId || technique.id || id;
  const name = technique.name || 'Technique Details';
  const tactics = technique.tactics || (technique.tactic ? [technique.tactic] : []);
  const subTechniques = technique.subTechniques || [];
  const parentTechnique = technique.parentTechnique;
  const associatedSoftware = technique.associatedSoftware || [];
  const associatedGroups = technique.associatedGroups || [];

  return (
    <div className="space-y-6 font-sans">
      <PageHeader
        title={`${externalId} - ${name}`}
        subtitle={
          technique.isSubTechnique
            ? `Sub-technique of ${technique.parentTechniqueId || 'Parent'}`
            : 'Enterprise ATT&CK Technique'
        }
        actions={
          <Button
            variant="outline"
            size="sm"
            icon={<ArrowLeft className="w-4 h-4" />}
            onClick={() => navigate(-1)}
          >
            Back
          </Button>
        }
      />

      {/* Main Technique Overview Card */}
      <Card>
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="px-2.5 py-1 rounded bg-purple-950 text-purple-400 border border-purple-800 font-bold text-sm">
                {externalId}
              </span>
              {technique.isSubTechnique && (
                <span className="px-2 py-0.5 rounded bg-amber-950/80 text-amber-400 border border-amber-800 text-[11px] font-bold">
                  Sub-technique
                </span>
              )}
            </div>

            {technique.url && (
              <a
                href={technique.url}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 text-xs text-purple-400 hover:text-purple-300 font-mono font-bold"
              >
                View on MITRE ATT&CK <ExternalLink className="w-3.5 h-3.5" />
              </a>
            )}
          </div>

          {/* Tactics list */}
          {tactics.length > 0 && (
            <div>
              <span className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider block mb-1.5">
                Associated Tactics
              </span>
              <div className="flex flex-wrap gap-2">
                {tactics.map((tac: string) => (
                  <span
                    key={tac}
                    className="px-2.5 py-1 rounded bg-slate-950 text-slate-200 border border-slate-800 text-xs font-mono font-semibold"
                  >
                    {tac}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Description */}
          {technique.description && (
            <div className="space-y-1.5 pt-2">
              <span className="text-xs font-mono font-bold text-slate-400 uppercase tracking-wider block">
                Description
              </span>
              <div className="p-4 bg-slate-950/80 rounded-xl border border-slate-800 text-sm text-slate-300 leading-relaxed font-sans whitespace-pre-line">
                {technique.description}
              </div>
            </div>
          )}
        </div>
      </Card>

      {/* Parent / Sub-techniques section */}
      {(parentTechnique || subTechniques.length > 0) && (
        <Card
          title={
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-purple-400" />
              <span className="font-mono font-bold text-slate-100">Hierarchy & Sub-techniques</span>
            </div>
          }
        >
          <div className="space-y-3 font-mono text-xs">
            {parentTechnique && (
              <div>
                <span className="text-slate-400 block mb-1">Parent Technique:</span>
                <button
                  onClick={() => navigate(`/mitre/${parentTechnique.externalId}`)}
                  className="px-3 py-1.5 rounded bg-slate-950 border border-slate-800 text-purple-400 font-bold hover:border-purple-500/60 inline-flex items-center gap-2"
                >
                  {parentTechnique.externalId} — {parentTechnique.name}
                </button>
              </div>
            )}

            {subTechniques.length > 0 && (
              <div>
                <span className="text-slate-400 block mb-1.5">
                  Sub-techniques ({subTechniques.length}):
                </span>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {subTechniques.map((sub: any) => (
                    <div
                      key={sub.externalId}
                      onClick={() => navigate(`/mitre/${sub.externalId}`)}
                      className="p-2.5 bg-slate-950 rounded-lg border border-slate-800 hover:border-purple-500/50 cursor-pointer transition-all flex items-center justify-between"
                    >
                      <span className="text-purple-400 font-bold">{sub.externalId}</span>
                      <span className="text-slate-200 font-sans truncate text-xs">{sub.name}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Card>
      )}

      {/* Associated Software / Threat Actors */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Associated Software */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-blue-400" />
              <span className="font-mono font-bold text-slate-100">
                Associated Software ({associatedSoftware.length})
              </span>
            </div>
          }
        >
          {associatedSoftware.length === 0 ? (
            <p className="text-xs text-slate-500 font-mono">No associated software records linked.</p>
          ) : (
            <div className="space-y-2 font-mono text-xs max-h-60 overflow-y-auto pr-1">
              {associatedSoftware.map((sw: any) => (
                <div
                  key={sw.externalId}
                  className="p-2.5 bg-slate-950/80 rounded-lg border border-slate-800 flex items-center justify-between"
                >
                  <span className="text-blue-400 font-bold">{sw.name}</span>
                  <span className="text-[10px] text-slate-400 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800">
                    {sw.externalId}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Associated Groups */}
        <Card
          title={
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4 text-amber-400" />
              <span className="font-mono font-bold text-slate-100">
                Associated Threat Actors ({associatedGroups.length})
              </span>
            </div>
          }
        >
          {associatedGroups.length === 0 ? (
            <p className="text-xs text-slate-500 font-mono">No associated threat actor groups linked.</p>
          ) : (
            <div className="space-y-2 font-mono text-xs max-h-60 overflow-y-auto pr-1">
              {associatedGroups.map((grp: any) => (
                <div
                  key={grp.externalId}
                  className="p-2.5 bg-slate-950/80 rounded-lg border border-slate-800 flex items-center justify-between"
                >
                  <span className="text-amber-400 font-bold">{grp.name}</span>
                  <span className="text-[10px] text-slate-400 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800">
                    {grp.externalId}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Advanced CTI Relationship Graph */}
      <RelationshipGraph entityType="MITRE" entityId={technique.id || technique.externalId} />
    </div>
  );
};
