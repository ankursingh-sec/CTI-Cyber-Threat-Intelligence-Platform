import React from 'react';
import { Bot, CheckCircle2, HelpCircle, FileSearch, AlertCircle, Loader2 } from 'lucide-react';
import { Card } from '../common/Card';
import { Button } from '../common/Button';
import { IOC, AIRecommendation } from '../../types';

interface AIThreatSummaryProps {
  ioc: IOC;
  onExplain?: () => void;
  isLoading?: boolean;
}

export const AIThreatSummary: React.FC<AIThreatSummaryProps> = ({
  ioc,
  onExplain,
  isLoading = false,
}) => {
  const aiAnalysis = ioc.aiAnalysis;
  const summaryText = aiAnalysis?.threatSummary || aiAnalysis?.summary || ioc.aiSummary;
  const confidence = aiAnalysis?.confidence || 'MEDIUM';
  const keyFindings = aiAnalysis?.keyFindings || [];
  const limitations = aiAnalysis?.limitations || [];

  // Parse recommendations into structured format if needed
  const recommendations: AIRecommendation[] = Array.isArray(aiAnalysis?.recommendations)
    ? aiAnalysis.recommendations
    : (ioc.recommendedActions || []).map((action) => ({
        priority: ioc.riskLevel === 'CRITICAL' || ioc.riskLevel === 'HIGH' ? 'HIGH' : 'MEDIUM',
        action,
        reason: 'Recommended security control based on collected CTI telemetry.',
      }));

  const confidenceStyles = {
    HIGH: 'bg-emerald-950/80 text-emerald-400 border-emerald-800',
    MEDIUM: 'bg-amber-950/80 text-amber-400 border-amber-800',
    LOW: 'bg-slate-950/80 text-slate-400 border-slate-800',
  };

  const priorityStyles = {
    HIGH: 'bg-red-950/80 text-red-400 border-red-800/80',
    MEDIUM: 'bg-amber-950/80 text-amber-400 border-amber-800/80',
    LOW: 'bg-emerald-950/80 text-emerald-400 border-emerald-800/80',
  };

  return (
    <Card
      title={
        <div className="flex items-center justify-between w-full">
          <div className="flex items-center gap-2 text-blue-400">
            <Bot className="w-5 h-5" />
            <span className="text-slate-100 font-mono font-bold">AI Threat Assessment</span>
          </div>

          <div className="flex items-center gap-3">
            <div
              className={`flex items-center gap-1.5 px-3 py-1 rounded-full border text-xs font-mono font-bold ${
                confidenceStyles[confidence] || confidenceStyles.MEDIUM
              }`}
              title="Confidence is based on multi-source CTI telemetry completeness and consistency"
            >
              <span>Confidence: {confidence}</span>
              <HelpCircle className="w-3.5 h-3.5 opacity-70" />
            </div>

            {onExplain && (
              <Button
                variant="outline"
                size="sm"
                icon={<FileSearch className="w-3.5 h-3.5" />}
                onClick={onExplain}
                disabled={isLoading}
              >
                Explain Analysis
              </Button>
            )}
          </div>
        </div>
      }
      glow="blue"
    >
      {isLoading ? (
        <div className="py-8 text-center space-y-3 font-mono">
          <Loader2 className="w-8 h-8 text-blue-400 animate-spin mx-auto" />
          <p className="text-sm text-slate-300">AI is analyzing the collected intelligence...</p>
        </div>
      ) : (
        <div className="space-y-5 text-xs sm:text-sm font-mono">
          {/* Executive Assessment Box */}
          <div className="bg-slate-950/70 p-4 rounded-xl border border-slate-800/90 leading-relaxed text-slate-200">
            <p className="font-sans text-sm sm:text-base leading-relaxed text-slate-200">
              {summaryText}
            </p>
          </div>

          {/* Key Findings List */}
          {keyFindings.length > 0 && (
            <div className="space-y-2.5">
              <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                Key Findings & Telemetry Signals:
              </h4>
              <div className="grid grid-cols-1 gap-2">
                {keyFindings.map((finding, idx) => (
                  <div
                    key={idx}
                    className="flex items-start gap-2.5 bg-slate-900/60 p-3 rounded-lg border border-slate-800/80 text-slate-300 text-xs font-sans"
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-blue-400 shrink-0 mt-1.5" />
                    <span>{finding}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Recommended Analyst Actions */}
          <div className="space-y-2.5">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400">
              Recommended SOC Analyst Actions:
            </h4>
            <div className="space-y-2">
              {recommendations.map((rec, idx) => (
                <div
                  key={idx}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-slate-900/80 p-3 rounded-lg border border-slate-800"
                >
                  <div className="flex items-start gap-2.5">
                    <CheckCircle2 className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-sans text-xs sm:text-sm font-semibold text-slate-200">
                        {rec.action}
                      </p>
                      {rec.reason && (
                        <p className="font-sans text-xs text-slate-400 mt-0.5">{rec.reason}</p>
                      )}
                    </div>
                  </div>
                  <span
                    className={`px-2.5 py-0.5 rounded border text-[10px] font-bold shrink-0 self-start sm:self-center uppercase ${
                      priorityStyles[rec.priority] || priorityStyles.MEDIUM
                    }`}
                  >
                    {rec.priority} PRIORITY
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Data Limitations Callout */}
          {limitations.length > 0 && (
            <div className="flex items-center gap-2 pt-1 text-[11px] text-slate-400">
              <AlertCircle className="w-3.5 h-3.5 text-slate-500 shrink-0" />
              <span>Limitations: {limitations.join(' • ')}</span>
            </div>
          )}
        </div>
      )}
    </Card>
  );
};
