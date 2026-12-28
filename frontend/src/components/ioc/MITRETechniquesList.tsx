import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Card } from '../common/Card';
import { Grid, ExternalLink, Shield, Cpu, Users, ArrowRight } from 'lucide-react';
import { mockMITRETechniques } from '../../mock/data';

interface MITRETechniquesListProps {
  techniqueIds: string[];
  mitreSource?: {
    status?: string;
    techniques?: Array<{
      id: string;
      name: string;
      description?: string | null;
      tactics?: string[];
      isSubTechnique?: boolean;
      parentTechniqueId?: string | null;
      url?: string | null;
    }>;
    software?: Array<{
      id: string;
      name: string;
      type?: string;
      aliases?: string[];
      url?: string | null;
    }>;
    groups?: Array<{
      id: string;
      name: string;
      aliases?: string[];
      url?: string | null;
    }>;
  };
}

export const MITRETechniquesList: React.FC<MITRETechniquesListProps> = ({
  techniqueIds,
  mitreSource,
}) => {
  const navigate = useNavigate();

  const sourceTechs = mitreSource?.techniques || [];
  const software = mitreSource?.software || [];
  const groups = mitreSource?.groups || [];

  // Fallback to basic technique IDs if mitreSource is not populated
  const displayTechs =
    sourceTechs.length > 0
      ? sourceTechs
      : techniqueIds.map((id) => {
          const matched = mockMITRETechniques.find((t) => t.id === id);
          return {
            id,
            name: matched?.name || (id === 'T1059' ? 'Command and Scripting Interpreter' : id === 'T1071' ? 'Application Layer Protocol' : 'Scheduled Task/Job'),
            tactics: matched?.tactic ? [matched.tactic] : ['Execution'],
            description: matched?.description || null,
            isSubTechnique: id.includes('.'),
            url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
          };
        });

  if (displayTechs.length === 0 && software.length === 0 && groups.length === 0) {
    return (
      <Card
        title={
          <div className="flex items-center gap-2">
            <Grid className="w-5 h-5 text-purple-400" />
            <span className="font-mono font-bold text-slate-100">MITRE ATT&CK Intelligence Context</span>
          </div>
        }
      >
        <p className="text-xs text-slate-400 font-mono py-2">
          No ATT&CK behavioral correlation found for this indicator.
        </p>
      </Card>
    );
  }

  return (
    <Card
      title={
        <div className="flex items-center gap-2">
          <Grid className="w-5 h-5 text-purple-400" />
          <span className="font-mono font-bold text-slate-100">MITRE ATT&CK Intelligence Context</span>
          <span className="text-[10px] font-mono font-normal px-2 py-0.5 rounded bg-purple-950/80 text-purple-300 border border-purple-800/80">
            Behavioral Layer
          </span>
        </div>
      }
      headerAction={
        <button
          onClick={() => navigate('/mitre')}
          className="text-xs text-purple-400 hover:text-purple-300 font-mono flex items-center gap-1"
        >
          Full Matrix <ArrowRight className="w-3.5 h-3.5" />
        </button>
      }
    >
      <div className="space-y-4">
        {/* Techniques Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {displayTechs.map((tech) => (
            <div
              key={tech.id}
              className="p-4 bg-slate-950/90 rounded-xl border border-slate-800 hover:border-purple-500/50 transition-all space-y-2 group"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-bold text-purple-400 bg-purple-950 px-2.5 py-0.5 rounded border border-purple-800">
                    {tech.id}
                  </span>
                  {tech.isSubTechnique && (
                    <span className="text-[10px] font-mono text-amber-400 bg-amber-950/60 px-1.5 py-0.5 rounded border border-amber-800/60">
                      Sub-technique
                    </span>
                  )}
                </div>
                {tech.url && (
                  <a
                    href={tech.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    onClick={(e) => e.stopPropagation()}
                    className="text-slate-500 hover:text-purple-400 transition-colors"
                    title="View official MITRE ATT&CK entry"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>

              <div>
                <h4 className="text-sm font-bold text-slate-100 font-sans group-hover:text-purple-300 transition-colors">
                  {tech.name}
                </h4>
                {tech.tactics && tech.tactics.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1">
                    {tech.tactics.map((tac) => (
                      <span
                        key={tac}
                        className="text-[10px] font-mono text-slate-300 bg-slate-900 px-1.5 py-0.5 rounded border border-slate-800"
                      >
                        Tactic: {tac}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {tech.description && (
                <p className="text-xs text-slate-400 font-sans line-clamp-2 leading-relaxed">
                  {tech.description}
                </p>
              )}
            </div>
          ))}
        </div>

        {/* Associated Software & Groups */}
        {(software.length > 0 || groups.length > 0) && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-3 border-t border-slate-800/80">
            {software.length > 0 && (
              <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800/80 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-slate-300">
                  <Cpu className="w-3.5 h-3.5 text-blue-400" />
                  <span>Associated Software / Malware ({software.length})</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {software.map((sw) => (
                    <span
                      key={sw.id}
                      className="text-xs font-mono text-blue-400 bg-blue-950/60 px-2 py-0.5 rounded border border-blue-900/60"
                      title={sw.type || 'malware'}
                    >
                      {sw.name} ({sw.id})
                    </span>
                  ))}
                </div>
              </div>
            )}

            {groups.length > 0 && (
              <div className="p-3 bg-slate-950/60 rounded-lg border border-slate-800/80 space-y-1.5">
                <div className="flex items-center gap-1.5 text-xs font-mono font-bold text-slate-300">
                  <Users className="w-3.5 h-3.5 text-amber-400" />
                  <span>Associated Threat Actors ({groups.length})</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {groups.map((grp) => (
                    <span
                      key={grp.id}
                      className="text-xs font-mono text-amber-400 bg-amber-950/60 px-2 py-0.5 rounded border border-amber-900/60"
                    >
                      {grp.name} ({grp.id})
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </Card>
  );
};
