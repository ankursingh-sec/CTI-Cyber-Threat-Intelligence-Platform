import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { Badge } from '../components/common/Badge';
import { Card } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { EmptyState } from '../components/common/EmptyState';
import { getThreatActorDetail } from '../services/api';
import { RelationshipGraph } from '../components/ioc/RelationshipGraph';
import { InvestigationTimeline } from '../components/timeline/InvestigationTimeline';
import { ThreatActor } from '../types';
import { ArrowLeft, Target, Bug, Grid, ShieldAlert, Database, Calendar } from 'lucide-react';

export const ThreatActorDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [actor, setActor] = useState<ThreatActor | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'overview' | 'campaigns' | 'iocs'>('overview');

  useEffect(() => {
    async function loadDetail() {
      if (!id) return;
      setLoading(true);
      try {
        const data = await getThreatActorDetail(id);
        setActor(data);
      } catch (err) {
        console.error('Failed to load actor profile:', err);
      } finally {
        setLoading(false);
      }
    }
    loadDetail();
  }, [id]);

  if (loading) return <SkeletonLoader type="card" />;

  if (!actor) {
    return (
      <div className="text-center py-12 space-y-4">
        <h2 className="text-xl font-bold font-mono text-slate-200">Threat Actor Profile Not Found</h2>
        <Button onClick={() => navigate('/threat-actors')}>Back to Threat Actors Directory</Button>
      </div>
    );
  }

  const relatedIOCList = actor.relatedIOCDetails && actor.relatedIOCDetails.length > 0
    ? actor.relatedIOCDetails
    : actor.relatedIOCs.map((iocVal) => ({
        id: iocVal,
        indicator: iocVal,
        type: (iocVal.includes('.') ? (iocVal.match(/^[0-9.]+$/) ? 'IPv4' : 'DOMAIN') : 'SHA256') as any,
        riskScore: 75,
        riskLevel: 'HIGH' as const,
        confidence: 'MEDIUM',
        source: 'CTI Telemetry',
        relationshipType: 'observed_infrastructure',
        firstSeen: actor.firstObserved,
        lastSeen: actor.lastObserved,
      }));

  return (
    <div className="space-y-6">
      <PageHeader
        title={actor.name}
        subtitle={`APT Group Profile • Origin: ${actor.origin}`}
        badge={<Badge level={actor.severity} size="lg" />}
        actions={
          <Button variant="outline" size="sm" icon={<ArrowLeft className="w-4 h-4" />} onClick={() => navigate('/threat-actors')}>
            Back to Directory
          </Button>
        }
      />

      {/* Header Profile Summary */}
      <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <span className="text-xs font-mono text-slate-400">Known Aliases:</span>
            <div className="flex flex-wrap gap-2 mt-1">
              {actor.aliases.length > 0 ? (
                actor.aliases.map((alias) => (
                  <span
                    key={alias}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-purple-400 font-bold"
                  >
                    {alias}
                  </span>
                ))
              ) : (
                <span className="text-xs font-mono text-slate-500">None tracked</span>
              )}
            </div>
          </div>
          <div className="text-right text-xs font-mono text-slate-400 space-y-1">
            <div>First Observed: <span className="text-slate-200 font-bold">{actor.firstObserved}</span></div>
            <div>Last Observed: <span className="text-slate-200 font-bold">{actor.lastObserved}</span></div>
            {actor.confidence && (
              <div>
                Attribution Confidence: <span className="text-blue-400 font-bold">{actor.confidence}</span>
              </div>
            )}
          </div>
        </div>

        <p className="text-sm text-slate-300 leading-relaxed font-sans">{actor.description}</p>
      </div>

      {/* Navigation Tabs */}
      <div className="flex border-b border-slate-800 text-xs font-mono">
        <button
          onClick={() => setActiveTab('overview')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors ${
            activeTab === 'overview'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Overview & Capabilities
        </button>
        <button
          onClick={() => setActiveTab('campaigns')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors ${
            activeTab === 'campaigns'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Tracked Campaigns ({actor.campaigns.length})
        </button>
        <button
          onClick={() => setActiveTab('iocs')}
          className={`px-4 py-3 border-b-2 font-bold transition-colors ${
            activeTab === 'iocs'
              ? 'border-blue-500 text-blue-400 bg-slate-900/50'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          Related IOCs ({relatedIOCList.length})
        </button>
      </div>

      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* Target Sectors & Motivation */}
          <Card title={<div className="flex items-center gap-2 text-cyan-400"><Target className="w-5 h-5" /> Target Sectors & Motivation</div>}>
            <div className="space-y-4">
              <div>
                <span className="text-xs font-mono text-slate-400 block mb-2">Targeted Industry Sectors:</span>
                <div className="flex flex-wrap gap-2">
                  {actor.targetSectors.length > 0 ? (
                    actor.targetSectors.map((sector) => (
                      <span key={sector} className="px-3 py-1 bg-cyan-950/60 border border-cyan-800 text-cyan-300 rounded-lg text-xs font-mono">
                        {sector}
                      </span>
                    ))
                  ) : (
                    <span className="text-xs font-mono text-slate-500">UNKNOWN</span>
                  )}
                </div>
              </div>
              <div className="pt-3 border-t border-slate-800/80 text-xs font-mono flex items-center justify-between">
                <span className="text-slate-400">Primary Motivation:</span>
                <span className="text-slate-100 font-bold">{actor.motivation || 'UNKNOWN'}</span>
              </div>
            </div>
          </Card>

          {/* Associated Malware */}
          <Card title={<div className="flex items-center gap-2 text-red-400"><Bug className="w-5 h-5" /> Associated Malware Families ({actor.associatedMalware.length})</div>}>
            <div className="space-y-2">
              {actor.associatedMalware.length > 0 ? (
                actor.associatedMalware.map((malware) => (
                  <div
                    key={malware}
                    onClick={() => navigate(`/malware/${encodeURIComponent(malware.toLowerCase())}`)}
                    className="p-3 bg-slate-950 border border-slate-800 rounded-lg hover:border-red-500/50 cursor-pointer transition-all flex items-center justify-between text-xs font-mono group"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-slate-100 group-hover:text-red-400 transition-colors">{malware}</span>
                    </div>
                    <span className="text-red-400 font-semibold flex items-center gap-1">
                      View Profile &rarr;
                    </span>
                  </div>
                ))
              ) : (
                <p className="text-xs text-slate-500 font-mono py-2">No malware families explicitly associated.</p>
              )}
            </div>
          </Card>

          {/* MITRE Techniques */}
          <Card title={<div className="flex items-center gap-2 text-purple-400"><Grid className="w-5 h-5" /> MITRE ATT&CK Techniques ({actor.mitreTechniques.length})</div>} className="md:col-span-2">
            <div className="flex flex-wrap gap-2">
              {actor.mitreTechniques.length > 0 ? (
                actor.mitreTechniques.map((tech) => {
                  const detail = actor.techniqueDetails?.find((td) => td.externalId === tech);
                  return (
                    <button
                      key={tech}
                      onClick={() => navigate(`/mitre/${tech}`)}
                      className="px-3 py-2 bg-slate-950 border border-slate-800 hover:border-purple-500/50 rounded-lg text-xs font-mono text-purple-400 font-bold transition-all flex items-center gap-2"
                      title={detail?.name || tech}
                    >
                      <span>{tech}</span>
                      {detail?.name && <span className="text-[10px] text-slate-400 font-normal border-l border-slate-800 pl-2">{detail.name}</span>}
                    </button>
                  );
                })
              ) : (
                <p className="text-xs text-slate-500 font-mono py-2">No MITRE ATT&CK techniques mapped.</p>
              )}
            </div>
          </Card>
        </div>
      )}

      {activeTab === 'campaigns' && (
        <div className="space-y-4">
          {actor.campaigns.length === 0 ? (
            <EmptyState
              title="Tracked Campaigns (0)"
              description="No active or historical cyber campaigns are currently attributed to this threat actor in the database."
            />
          ) : (
            actor.campaigns.map((camp, idx) => (
              <Card
                key={camp.id || idx}
                title={camp.name}
                headerAction={
                  <div className="flex items-center gap-2">
                    {camp.confidence && (
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 font-bold">
                        {camp.confidence} CONFIDENCE
                      </span>
                    )}
                    <span className="text-xs font-mono text-blue-400 flex items-center gap-1">
                      <Calendar className="w-3.5 h-3.5" /> {camp.date}
                    </span>
                  </div>
                }
              >
                <div className="space-y-3">
                  <p className="text-xs text-slate-300 font-mono leading-relaxed">{camp.description}</p>
                  {camp.targetedSectors && camp.targetedSectors.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-2 border-t border-slate-800/80">
                      <span className="text-[10px] font-mono text-slate-400 mr-2">Targeted:</span>
                      {camp.targetedSectors.map((sec) => (
                        <span key={sec} className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 text-slate-300 border border-slate-800">
                          {sec}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </Card>
            ))
          )}
        </div>
      )}

      {activeTab === 'iocs' && (
        <Card title={`Attributed Indicators of Compromise (${relatedIOCList.length})`}>
          {relatedIOCList.length === 0 ? (
            <EmptyState
              title="Related IOCs (0)"
              description="No infrastructure or technical indicators have been linked to this threat actor."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 bg-slate-950/60">
                    <th className="p-3">Indicator</th>
                    <th className="p-3">Type</th>
                    <th className="p-3">Risk Level</th>
                    <th className="p-3">Confidence</th>
                    <th className="p-3">First Seen</th>
                    <th className="p-3">Last Seen</th>
                    <th className="p-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {relatedIOCList.map((iocItem) => (
                    <tr
                      key={iocItem.id}
                      onClick={() => navigate(`/ioc/${encodeURIComponent(iocItem.indicator)}`)}
                      className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      <td className="p-3 font-bold text-slate-100">{iocItem.indicator}</td>
                      <td className="p-3 text-slate-300">{iocItem.type}</td>
                      <td className="p-3">
                        <Badge level={iocItem.riskLevel} size="sm" />
                      </td>
                      <td className="p-3 text-purple-400 font-semibold">{iocItem.confidence}</td>
                      <td className="p-3 text-slate-400">{iocItem.firstSeen}</td>
                      <td className="p-3 text-slate-400">{iocItem.lastSeen}</td>
                      <td className="p-3 text-right text-blue-400 font-semibold group-hover:underline">
                        View Report &rarr;
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {/* Advanced CTI Relationship Graph */}
      <RelationshipGraph entityType="THREAT_ACTOR" entityId={actor.id} />

      {/* Chronological Investigation Timeline */}
      <InvestigationTimeline entityType="THREAT_ACTOR" entityId={actor.id} />
    </div>
  );
};
