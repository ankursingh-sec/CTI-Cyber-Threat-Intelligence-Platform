import React from 'react';

interface ThreatScoreGaugeProps {
  score: number; // 0 - 100
  riskLevel: string;
}

export const ThreatScoreGauge: React.FC<ThreatScoreGaugeProps> = ({ score, riskLevel }) => {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const getScoreColor = () => {
    if (score >= 80) return '#ef4444'; // Red
    if (score >= 60) return '#f97316'; // Orange
    if (score >= 40) return '#eab308'; // Amber
    return '#10b981'; // Green
  };

  return (
    <div className="flex flex-col items-center justify-center p-4">
      <div className="relative w-36 h-36 flex items-center justify-center">
        <svg className="w-full h-full transform -rotate-90">
          <circle
            cx="72"
            cy="72"
            r={radius}
            stroke="#1e293b"
            strokeWidth="10"
            fill="transparent"
          />
          <circle
            cx="72"
            cy="72"
            r={radius}
            stroke={getScoreColor()}
            strokeWidth="10"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            strokeLinecap="round"
            fill="transparent"
            className="transition-all duration-1000 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span className="text-3xl font-extrabold font-mono text-slate-100">{score}</span>
          <span className="text-[10px] font-mono text-slate-400 uppercase tracking-widest">/ 100</span>
        </div>
      </div>
      <span className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300 mt-2">
        Threat Score ({riskLevel})
      </span>
    </div>
  );
};
