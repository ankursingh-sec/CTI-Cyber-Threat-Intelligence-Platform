import React from 'react';
import { Loader2, CheckCircle2, AlertTriangle, XCircle, ShieldCheck } from 'lucide-react';

export interface JobProgressBarProps {
  status: string;
  stage: string;
  progress: number;
  indicator?: string;
  error?: string | null;
}

const STAGE_LABELS: Record<string, string> = {
  QUEUED: 'Analysis queued in background pipeline',
  INITIALIZING: 'Initializing CTI enrichment pipeline',
  VIRUSTOTAL: 'Querying VirusTotal threat intelligence',
  ABUSEIPDB: 'Querying AbuseIPDB reputation API',
  OTX: 'Querying AlienVault OTX pulses',
  NVD: 'Querying NIST NVD vulnerability database',
  MITRE: 'Correlating MITRE ATT&CK techniques & tactics',
  MALWARE: 'Analyzing associated malware families',
  THREAT_ACTOR: 'Correlating threat actor attribution',
  RISK_SCORING: 'Calculating deterministic multi-source risk score',
  CORRELATION: 'Constructing threat relationship graph',
  TIMELINE: 'Updating threat investigation timeline',
  AI_ANALYSIS: 'Synthesizing Google Gemini AI threat assessment',
  FINALIZING: 'Finalizing private investigation record',
  COMPLETED: 'Analysis Completed Successfully',
  COMPLETED_WITH_WARNINGS: 'Analysis Completed (Partial Intelligence)',
  FAILED: 'Analysis Processing Failed',
};

export const JobProgressBar: React.FC<JobProgressBarProps> = ({
  status,
  stage,
  progress,
  indicator,
  error,
}) => {
  const isCompleted = status === 'COMPLETED' || status === 'COMPLETED_WITH_WARNINGS';
  const isFailed = status === 'FAILED';
  const isWarning = status === 'COMPLETED_WITH_WARNINGS';
  const label = STAGE_LABELS[stage] || STAGE_LABELS[status] || `Processing stage: ${stage}`;

  return (
    <div className="bg-slate-900/95 border border-cyan-500/30 rounded-xl p-5 space-y-4 shadow-xl shadow-cyan-950/20 font-mono">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          {isCompleted ? (
            isWarning ? (
              <AlertTriangle className="w-5 h-5 text-amber-400" />
            ) : (
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            )
          ) : isFailed ? (
            <XCircle className="w-5 h-5 text-rose-500" />
          ) : (
            <Loader2 className="w-5 h-5 text-cyan-400 animate-spin" />
          )}
          <div>
            <h4 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <span>{label}</span>
              {indicator && (
                <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-cyan-400">
                  {indicator}
                </span>
              )}
            </h4>
            <p className="text-xs text-slate-400">
              {isCompleted
                ? 'All CTI telemetry providers processed and stored in database.'
                : isFailed
                ? error || 'Job processing failed. Check logs for details.'
                : 'Background worker running asynchronous CTI processing pipeline...'}
            </p>
          </div>
        </div>

        <div className="text-right">
          <span className={`text-lg font-bold ${isCompleted ? 'text-emerald-400' : isFailed ? 'text-rose-400' : 'text-cyan-400'}`}>
            {progress}%
          </span>
        </div>
      </div>

      {/* Progress Bar Container */}
      <div className="w-full bg-slate-950 h-2.5 rounded-full overflow-hidden border border-slate-800 relative">
        <div
          className={`h-full transition-all duration-500 ease-out rounded-full ${
            isFailed
              ? 'bg-rose-500'
              : isCompleted
              ? 'bg-gradient-to-r from-emerald-500 to-teal-400'
              : 'bg-gradient-to-r from-cyan-500 via-blue-500 to-indigo-500 animate-pulse'
          }`}
          style={{ width: `${Math.min(Math.max(progress, 5), 100)}%` }}
        />
      </div>

      {!isCompleted && !isFailed && (
        <div className="flex justify-between items-center text-[11px] text-slate-500 pt-1">
          <span className="flex items-center gap-1.5 text-cyan-400/80">
            <ShieldCheck className="w-3.5 h-3.5" /> BullMQ Asynchronous Pipeline
          </span>
          <span>HTTP 202 Accepted • Status auto-syncs via Socket.IO</span>
        </div>
      )}
    </div>
  );
};
