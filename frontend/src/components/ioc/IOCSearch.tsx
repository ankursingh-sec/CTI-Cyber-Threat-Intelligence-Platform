import React, { useState } from 'react';
import { Search, ShieldAlert, ArrowRight, Sparkles } from 'lucide-react';
import { Button } from '../common/Button';

interface IOCSearchProps {
  onSearch: (query: string) => void;
  initialQuery?: string;
  isLoading?: boolean;
}

export const sampleQueries = [
  { label: 'IP Address', value: '185.220.101.7', type: 'IP' },
  { label: 'Domain', value: 'malicious-domain.com', type: 'Domain' },
  { label: 'SHA256 Payload', value: 'b3f5c6d8e9a71029384756102938475610293847561029384756102938475610', type: 'SHA256' },
  { label: 'Vulnerability', value: 'CVE-2024-3094', type: 'CVE' }
];

export const IOCSearch: React.FC<IOCSearchProps> = ({
  onSearch,
  initialQuery = '',
  isLoading = false,
}) => {
  const [query, setQuery] = useState(initialQuery);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (query.trim()) {
      onSearch(query.trim());
    }
  };

  return (
    <div className="bg-slate-900/90 rounded-2xl border border-slate-800 p-6 sm:p-8 subtle-glow mb-8">
      <div className="max-w-3xl mx-auto text-center space-y-3 mb-6">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-blue-600/10 border border-blue-500/30 text-blue-400 text-xs font-mono font-semibold">
          <Sparkles className="w-3.5 h-3.5" /> Multi-Source Threat Intelligence Engine
        </div>
        <h2 className="text-2xl sm:text-3xl font-bold font-mono text-slate-100">
          Analyze an Indicator
        </h2>
        <p className="text-xs sm:text-sm text-slate-400">
          Search IPv4, IPv6, Domain, URL, MD5, SHA1, SHA256, or CVE identifiers.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="max-w-3xl mx-auto">
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-4 top-3.5 w-5 h-5 text-slate-400 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="IP address, domain, URL, hash, CVE..."
              className="w-full pl-12 pr-4 py-3.5 bg-slate-950/90 border border-slate-700/80 rounded-xl text-sm sm:text-base text-slate-100 font-mono placeholder-slate-500 focus:outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-500/40 shadow-inner"
            />
          </div>
          <Button
            type="submit"
            size="lg"
            isLoading={isLoading}
            icon={<ArrowRight className="w-5 h-5" />}
            className="shrink-0"
          >
            Analyze
          </Button>
        </div>
      </form>

      {/* Format pills & clickable suggestions */}
      <div className="max-w-3xl mx-auto mt-6 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <span className="text-slate-400 font-semibold">Try examples:</span>
        <div className="flex flex-wrap gap-2">
          {sampleQueries.map((sample) => (
            <button
              key={sample.value}
              type="button"
              onClick={() => {
                setQuery(sample.value);
                onSearch(sample.value);
              }}
              className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:text-blue-400 hover:border-blue-500/50 transition-all flex items-center gap-1.5"
            >
              <span className="text-[10px] text-blue-400 font-bold uppercase">{sample.type}</span>
              <span className="truncate max-w-[120px]">{sample.value}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
