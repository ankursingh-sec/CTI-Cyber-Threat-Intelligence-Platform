import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { PageHeader } from '../components/layout/PageHeader';
import { Badge } from '../components/common/Badge';
import { Card } from '../components/common/Card';
import { Button } from '../components/common/Button';
import { SkeletonLoader } from '../components/common/SkeletonLoader';
import { getCVEDetail } from '../services/api';
import { RelationshipGraph } from '../components/ioc/RelationshipGraph';
import { InvestigationTimeline } from '../components/timeline/InvestigationTimeline';
import { CVE } from '../types';
import { ArrowLeft, AlertTriangle, ExternalLink, ShieldCheck, Bug, Users, CheckCircle2 } from 'lucide-react';

export const CVEDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [cve, setCve] = useState<CVE | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadDetail() {
      if (!id) return;
      setLoading(true);
      try {
        const data = await getCVEDetail(id);
        setCve(data);
      } catch (err) {
        console.error('Failed to load CVE profile:', err);
      } finally {
        setLoading(false);
      }
    }
    loadDetail();
  }, [id]);

  if (loading) return <SkeletonLoader type="card" />;

  if (!cve) {
    return (
      <div className="text-center py-12 space-y-4">
        <h2 className="text-xl font-bold font-mono text-slate-200">Vulnerability Profile Not Found</h2>
        <Button onClick={() => navigate('/cves')}>Back to CVE Database</Button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={cve.id}
        subtitle={`Published: ${cve.publishedDate} • CVSS Score: ${cve.cvssScore}`}
        badge={<Badge level={cve.severity} size="lg" />}
        actions={
          <Button variant="outline" size="sm" icon={<ArrowLeft className="w-4 h-4" />} onClick={() => navigate('/cves')}>
            Back to CVE Explorer
          </Button>
        }
      />

      {/* Header Metric Bar */}
      <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800 text-xs font-mono">
          <div className="flex items-center gap-3">
            <span className="text-slate-400 font-bold">CVSS v3.1 Base Score:</span>
            <span className="px-3 py-1 bg-amber-950 text-amber-400 border border-amber-800 font-extrabold text-sm rounded-lg">
              {cve.cvssScore} / 10.0
            </span>
          </div>
          <div className="flex items-center gap-2">
            {cve.cisaKev && (
              <span className="px-2.5 py-1 rounded bg-red-950 text-red-400 border border-red-800 font-bold">
                CISA KEV Listed
              </span>
            )}
            {cve.wildExploitation && (
              <span className="px-2.5 py-1 rounded bg-orange-950 text-orange-400 border border-orange-800 font-bold">
                Active Exploitation Observed
              </span>
            )}
          </div>
        </div>
        <p className="text-sm text-slate-300 font-sans leading-relaxed">{cve.description}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Affected Products */}
        <Card title={<div className="flex items-center gap-2 text-amber-400"><AlertTriangle className="w-5 h-5" /> Affected Products & Versions</div>}>
          <ul className="space-y-2 font-mono text-xs text-slate-200">
            {cve.affectedProducts.map((product, idx) => (
              <li key={idx} className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                <span>{product}</span>
              </li>
            ))}
          </ul>
        </Card>

        {/* Recommended Mitigations */}
        <Card title={<div className="flex items-center gap-2 text-emerald-400"><ShieldCheck className="w-5 h-5" /> Analyst Recommended Mitigations</div>}>
          <ul className="space-y-2 font-mono text-xs text-slate-200">
            {cve.mitigations.map((mit, idx) => (
              <li key={idx} className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <span>{mit}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      {/* External References & Related Entities */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card title={<div className="flex items-center gap-2 text-purple-400"><Users className="w-5 h-5" /> Exploiting Threat Actors</div>}>
          <div className="space-y-2 font-mono text-xs">
            {cve.relatedActors.length > 0 ? (
              cve.relatedActors.map((actor) => (
                <div
                  key={actor}
                  onClick={() => navigate(`/threat-actors/${encodeURIComponent(actor)}`)}
                  className="p-3 bg-slate-950 rounded-lg border border-slate-800 hover:border-purple-500/50 cursor-pointer flex items-center justify-between"
                >
                  <span className="text-slate-100 font-bold">{actor}</span>
                  <span className="text-purple-400">View APT Profile &rarr;</span>
                </div>
              ))
            ) : (
              <p className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-slate-400">
                No threat actors currently attributed to this CVE.
              </p>
            )}
          </div>
        </Card>

        <Card title={<div className="flex items-center gap-2 text-red-400"><Bug className="w-5 h-5" /> Associated Malware Payloads</div>}>
          <div className="space-y-2 font-mono text-xs">
            {cve.relatedMalware.length > 0 ? (
              cve.relatedMalware.map((malware) => (
                <div
                  key={malware}
                  onClick={() => navigate(`/malware/${encodeURIComponent(malware)}`)}
                  className="p-3 bg-slate-950 rounded-lg border border-slate-800 hover:border-red-500/50 cursor-pointer flex items-center justify-between"
                >
                  <span className="text-slate-100 font-bold">{malware}</span>
                  <span className="text-red-400">View Payload &rarr;</span>
                </div>
              ))
            ) : (
              <p className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-slate-400">
                No malware payloads currently linked to this CVE.
              </p>
            )}
          </div>
        </Card>
      </div>

      {/* NVD & External References */}
      <Card title="References & Advisories">
        <div className="space-y-2 font-mono text-xs">
          {cve.references.map((ref, idx) => (
            <a
              key={idx}
              href={ref}
              target="_blank"
              rel="noreferrer"
              className="p-2.5 bg-slate-950 border border-slate-800 rounded-lg hover:border-blue-500/50 text-blue-400 hover:text-blue-300 flex items-center justify-between truncate"
            >
              <span className="truncate">{ref}</span>
              <ExternalLink className="w-4 h-4 shrink-0 ml-2" />
            </a>
          ))}
        </div>
      </Card>

      {/* Advanced CTI Relationship Graph */}
      <RelationshipGraph entityType="CVE" entityId={cve.id} />

      {/* Chronological Threat Timeline */}
      <InvestigationTimeline entityType="CVE" entityId={cve.id} />
    </div>
  );
};
