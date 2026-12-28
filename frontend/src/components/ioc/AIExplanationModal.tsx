import React from 'react';
import { Modal } from '../common/Modal';
import { ShieldAlert, Database, Network, AlertTriangle } from 'lucide-react';
import { AIExplanation } from '../../types';

interface AIExplanationModalProps {
  isOpen: boolean;
  onClose: () => void;
  explanation: AIExplanation | null;
  iocValue: string;
}

export const AIExplanationModal: React.FC<AIExplanationModalProps> = ({
  isOpen,
  onClose,
  explanation,
  iocValue,
}) => {
  if (!explanation) return null;

  const isUnavailable =
    Boolean(explanation.riskAnalysis?.toLowerCase().includes('ai analysis is currently unavailable')) ||
    Boolean(explanation.riskAnalysis?.toLowerCase().includes('gemini ai service unavailable'));

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={`AI Evidence Explanation: ${iocValue}`}
      maxWidth="2xl"
    >
      <div className="space-y-6 text-xs sm:text-sm font-mono text-slate-300">
        {/* AI Provider Badge */}
        <div className="flex items-center justify-between bg-slate-900 px-3 py-2 rounded-lg border border-slate-800 text-xs">
          <span className="text-slate-400 font-bold">AI Engine:</span>
          <span className="px-2 py-0.5 rounded bg-blue-950 border border-blue-800 text-blue-400 font-bold uppercase text-[11px]">
            Google Gemini (gemini-3.8-flash)
          </span>
        </div>

        {isUnavailable && (
          <div className="bg-red-950/40 p-4 rounded-xl border border-red-800/80 text-red-300 space-y-2">
            <div className="flex items-center gap-2 font-bold uppercase tracking-wider text-xs text-red-400">
              <AlertTriangle className="w-4 h-4" />
              <span>AI Threat Analysis Unavailable</span>
            </div>
            <p className="font-sans text-xs">
              The Google Gemini Cloud AI service was temporarily unable to generate the evidence explanation.
            </p>
          </div>
        )}

        {/* Risk Analysis Rationale */}
        <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2">
          <div className="flex items-center gap-2 text-blue-400 font-bold uppercase tracking-wider text-xs">
            <ShieldAlert className="w-4 h-4" />
            <span>Authoritative Deterministic Risk Rationale</span>
          </div>
          <p className="text-slate-300 leading-relaxed font-sans text-sm">
            {explanation.riskAnalysis}
          </p>
        </div>

        {/* Intelligence Source Contributions */}
        {explanation.sourceContributions && explanation.sourceContributions.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-slate-400 font-bold uppercase tracking-wider text-xs">
              <Database className="w-4 h-4 text-emerald-400" />
              <span>Source Intelligence Telemetry Breakdown</span>
            </div>

            <div className="grid grid-cols-1 gap-2.5">
              {explanation.sourceContributions.map((contrib, idx) => (
                <div
                  key={idx}
                  className="bg-slate-900/90 p-3.5 rounded-lg border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div>
                    <span className="font-bold text-slate-100 uppercase text-xs">
                      {contrib.source}
                    </span>
                    <p className="text-slate-400 font-sans text-xs mt-1">{contrib.summary}</p>
                  </div>
                  <span
                    className={`px-2.5 py-1 rounded text-xs font-bold shrink-0 self-start sm:self-center uppercase ${
                      contrib.status === 'SUCCESS'
                        ? 'bg-emerald-950 border border-emerald-800 text-emerald-400'
                        : 'bg-slate-950 border border-slate-800 text-slate-400'
                    }`}
                  >
                    {contrib.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* MITRE Context */}
        {explanation.mitreContext && (
          <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 text-purple-400 font-bold uppercase tracking-wider text-xs">
              <Network className="w-4 h-4" />
              <span>MITRE ATT&CK Tactical Interpretation</span>
            </div>
            <p className="text-slate-300 leading-relaxed font-sans text-sm">
              {explanation.mitreContext}
            </p>
          </div>
        )}

        {/* Missing or Conflicting Evidence */}
        {explanation.missingOrConflictingEvidence && (
          <div className="bg-amber-950/20 p-4 rounded-xl border border-amber-900/50 space-y-2">
            <div className="flex items-center gap-2 text-amber-400 font-bold uppercase tracking-wider text-xs">
              <AlertTriangle className="w-4 h-4" />
              <span>Missing Telemetry & Data Limitations</span>
            </div>
            <p className="text-amber-200/90 leading-relaxed font-sans text-xs">
              {explanation.missingOrConflictingEvidence}
            </p>
          </div>
        )}
      </div>
    </Modal>
  );
};
