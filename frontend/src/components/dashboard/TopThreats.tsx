import React from 'react';
import { Card } from '../common/Card';
import { useNavigate } from 'react-router-dom';

interface ThreatItem {
  name: string;
  count: number;
  severity: string;
  percentage: number;
}

interface TopThreatsProps {
  threats: ThreatItem[];
}

export const TopThreats: React.FC<TopThreatsProps> = ({ threats }) => {
  const navigate = useNavigate();

  const getBarColor = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return 'bg-gradient-to-r from-red-600 to-red-500';
      case 'HIGH':
        return 'bg-gradient-to-r from-orange-600 to-orange-500';
      case 'MEDIUM':
        return 'bg-gradient-to-r from-amber-600 to-amber-500';
      default:
        return 'bg-gradient-to-r from-blue-600 to-blue-500';
    }
  };

  return (
    <Card
      title="Top Threats"
      subtitle="Highest volume active malware families"
    >
      <div className="space-y-4">
        {threats.map((threat) => (
          <div
            key={threat.name}
            onClick={() => navigate(`/malware/${threat.name.toLowerCase()}`)}
            className="group cursor-pointer space-y-1.5"
          >
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="font-bold text-slate-200 group-hover:text-blue-400 transition-colors">
                {threat.name}
              </span>
              <span className="text-slate-400 font-semibold">{threat.count}</span>
            </div>
            <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-500 ${getBarColor(
                  threat.severity
                )}`}
                style={{ width: `${threat.percentage}%` }}
              />
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
};
