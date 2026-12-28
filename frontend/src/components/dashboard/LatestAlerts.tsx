import React from 'react';
import { Card } from '../common/Card';
import { Badge } from '../common/Badge';
import { SystemAlert } from '../../types';

interface LatestAlertsProps {
  alerts: SystemAlert[];
}

export const LatestAlerts: React.FC<LatestAlertsProps> = ({ alerts }) => {
  return (
    <Card
      title="Latest Alerts"
      subtitle="Real-time security event feed"
    >
      <div className="space-y-3">
        {alerts.map((alert) => (
          <div
            key={alert.id}
            className="p-3 bg-slate-950/60 rounded-lg border border-slate-800/80 flex items-start justify-between gap-3 hover:border-slate-700 transition-all"
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Badge level={alert.severity} size="sm" />
                <span className="text-[10px] text-slate-400 font-mono">{alert.time}</span>
              </div>
              <p className="text-xs font-semibold text-slate-100">{alert.title}</p>
              <p className="text-[10px] text-slate-400 font-mono">{alert.source}</p>
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
};
