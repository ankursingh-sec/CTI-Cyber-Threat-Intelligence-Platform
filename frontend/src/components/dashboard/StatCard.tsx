import React from 'react';

interface StatCardProps {
  title: string;
  value: string | number;
  trend?: string;
  icon: React.ReactNode;
  color?: 'blue' | 'red' | 'purple' | 'amber';
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  trend,
  icon,
  color = 'blue',
}) => {
  const getColorStyles = () => {
    switch (color) {
      case 'red':
        return 'text-red-400 bg-red-950/40 border-red-900/50 subtle-glow-red';
      case 'purple':
        return 'text-purple-400 bg-purple-950/40 border-purple-900/50 subtle-glow-purple';
      case 'amber':
        return 'text-amber-400 bg-amber-950/40 border-amber-900/50';
      default:
        return 'text-blue-400 bg-blue-950/40 border-blue-900/50 subtle-glow';
    }
  };

  return (
    <div className="bg-slate-900/90 rounded-xl border border-slate-800/80 p-5 flex flex-col justify-between hover:border-slate-700 transition-all">
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-mono font-medium text-slate-400 uppercase tracking-wider">
          {title}
        </span>
        <div className={`p-2 rounded-lg border ${getColorStyles()}`}>{icon}</div>
      </div>
      <div>
        <div className="text-2xl sm:text-3xl font-bold font-mono text-slate-100 tracking-tight">
          {typeof value === 'number' ? value.toLocaleString() : value}
        </div>
        {trend && (
          <p className="text-[11px] font-mono text-slate-400 mt-1 flex items-center gap-1">
            <span className="text-slate-300 font-semibold">{trend}</span>
          </p>
        )}
      </div>
    </div>
  );
};
