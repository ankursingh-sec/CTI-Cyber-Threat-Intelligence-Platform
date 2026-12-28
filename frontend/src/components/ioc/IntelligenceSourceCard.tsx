import React from 'react';
import { IntelligenceSources } from '../../types';
import { ShieldCheck, ShieldAlert, Radio, Server, Database, AlertTriangle, MapPin } from 'lucide-react';

interface IntelligenceSourceCardProps {
  sources: IntelligenceSources;
}

export const IntelligenceSourceCard: React.FC<IntelligenceSourceCardProps> = ({ sources }) => {
  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 sm:gap-4">
      {/* VirusTotal Card */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-xs font-mono font-bold text-slate-200">VirusTotal</span>
          <ShieldAlert className="w-4 h-4 text-red-400" />
        </div>
        <div>
          <div className="text-xl font-bold font-mono text-slate-100">
            {sources.virusTotal?.status === 'NOT_APPLICABLE' ? 'N/A' : `${sources.virusTotal?.detections ?? 0} / ${sources.virusTotal?.total ?? 0}`}
          </div>
          <span className="text-[10px] font-mono text-slate-400">Detections</span>
        </div>
      </div>

      {/* AbuseIPDB Card */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-xs font-mono font-bold text-slate-200">AbuseIPDB</span>
          <Radio className="w-4 h-4 text-orange-400" />
        </div>
        <div>
          <div className="text-xl font-bold font-mono text-slate-100">
            {sources.abuseIPDB?.status === 'NOT_APPLICABLE' ? 'N/A' : `${sources.abuseIPDB?.score ?? 0} / 100`}
          </div>
          <span className="text-[10px] font-mono text-slate-400">Abuse Score</span>
        </div>
      </div>

      {/* AlienVault OTX Card */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-xs font-mono font-bold text-slate-200">AlienVault OTX</span>
          <Database className="w-4 h-4 text-purple-400" />
        </div>
        <div>
          <div className="text-xl font-bold font-mono text-slate-100">
            {sources.otx?.status === 'NOT_APPLICABLE' ? 'N/A' : `${sources.otx?.pulsesCount ?? 0}`}
          </div>
          <span className="text-[10px] font-mono text-slate-400">Sightings / Pulses</span>
        </div>
      </div>

      {/* IP Geolocation Card */}
      {sources.location ? (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-mono font-bold text-slate-200">IP Location</span>
            <MapPin className="w-4 h-4 text-cyan-400" />
          </div>
          <div>
            <div className="text-sm font-bold font-mono text-cyan-400 truncate" title={[sources.location.city, sources.location.region, sources.location.country].filter(Boolean).join(', ') || 'Resolved'}>
              {[sources.location.city, sources.location.country || sources.location.countryCode].filter(Boolean).join(', ') || 'Resolved'}
            </div>
            <span className="text-[10px] font-mono text-slate-400 truncate block">
              {sources.location.isp || sources.location.org || sources.location.asn || 'Geo Engine'}
            </span>
          </div>
        </div>
      ) : (
        /* NIST NVD Card (for CVEs) or Shodan Card */
        sources.nvd && sources.nvd.status !== 'NOT_APPLICABLE' ? (
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
            <div className="flex items-center justify-between text-slate-400 mb-2">
              <span className="text-xs font-mono font-bold text-slate-200">NIST NVD</span>
              <AlertTriangle className="w-4 h-4 text-amber-400" />
            </div>
            <div>
              <div className="text-xl font-bold font-mono text-amber-400">
                {sources.nvd.cvss?.baseScore ? `${sources.nvd.cvss.baseScore} / 10` : 'N/A'}
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                {sources.nvd.cvss?.severity || sources.nvd.status}
              </span>
            </div>
          </div>
        ) : (
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
            <div className="flex items-center justify-between text-slate-400 mb-2">
              <span className="text-xs font-mono font-bold text-slate-200">Shodan</span>
              <Server className="w-4 h-4 text-blue-400" />
            </div>
            <div>
              <div className="text-xl font-bold font-mono text-slate-100">
                {sources.shodan?.openPorts?.length || 0}
              </div>
              <span className="text-[10px] font-mono text-slate-400">Open Ports</span>
            </div>
          </div>
        )
      )}

      {/* CISA KEV Card */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col justify-between hover:border-slate-700 transition-all">
        <div className="flex items-center justify-between text-slate-400 mb-2">
          <span className="text-xs font-mono font-bold text-slate-200">CISA KEV</span>
          <ShieldCheck className={`w-4 h-4 ${sources.cisa?.listed ? 'text-red-400' : 'text-emerald-400'}`} />
        </div>
        <div>
          <div className={`text-base font-bold font-mono ${sources.cisa?.listed ? 'text-red-400' : 'text-emerald-400'}`}>
            {sources.cisa?.listed ? 'LISTED' : 'NOT LISTED'}
          </div>
          <span className="text-[10px] font-mono text-slate-400">Advisory Status</span>
        </div>
      </div>
    </div>
  );
};

