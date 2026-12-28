import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  ShieldAlert,
  LayoutDashboard,
  Search,
  Users,
  Bug,
  AlertTriangle,
  Grid,
  FileText,
  Clock,
  Settings,
  Circle,
  Newspaper
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

export const navItems = [
  { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { name: 'IOC Analysis', path: '/ioc', icon: Search },
  { name: 'Threat Actors', path: '/threat-actors', icon: Users },
  { name: 'Malware', path: '/malware', icon: Bug },
  { name: 'CVEs', path: '/cves', icon: AlertTriangle },
  { name: 'MITRE ATT&CK', path: '/mitre', icon: Grid },
  { name: 'Threat News', path: '/news', icon: Newspaper },
  { name: 'Reports', path: '/reports', icon: FileText },
  { name: 'Timeline', path: '/timeline', icon: Clock },
  { name: 'Settings', path: '/settings', icon: Settings },
];

export const Sidebar: React.FC = () => {
  const { user } = useAuth();

  return (
    <aside className="hidden md:flex flex-col w-64 shrink-0 bg-slate-950 border-r border-slate-800/80 min-h-screen sticky top-0 z-30">
      {/* Brand Header */}
      <div className="flex items-center gap-3 px-6 py-5 border-b border-slate-800/80">
        <div className="p-1 bg-slate-900 border border-blue-500/40 rounded-xl subtle-glow shrink-0 overflow-hidden shadow-lg shadow-blue-950/50">
          <img src="/logo.png" alt="SOC Sentinel Ghost Logo" className="w-9 h-9 object-cover rounded-lg" />
        </div>
        <div>
          <h1 className="text-base font-bold tracking-tight text-slate-100 font-mono">
            CTI PLATFORM
          </h1>
          <span className="text-[10px] font-mono text-slate-400 tracking-wider uppercase">
            SOC Sentinel v2.4
          </span>
        </div>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        <div className="px-3 py-1.5 text-[11px] font-mono font-semibold uppercase tracking-wider text-slate-400">
          Navigation
        </div>
        {navItems.map((item) => {
          const Icon = item.icon;
          return (
            <NavLink
              key={item.path}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30 subtle-glow font-semibold'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900/60'
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{item.name}</span>
            </NavLink>
          );
        })}
      </nav>

      {/* Bottom Analyst Status Badge */}
      <div className="p-4 border-t border-slate-800/80 bg-slate-950/80">
        <div className="flex items-center gap-3 p-2.5 rounded-xl bg-slate-900/80 border border-slate-800/80">
          <div className="relative">
            <div className="w-9 h-9 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300 font-bold text-xs uppercase overflow-hidden">
              {user?.avatar ? (
                <img src={user.avatar} alt={user.name} className="w-full h-full object-cover" />
              ) : (
                user?.name?.slice(0, 2) || 'SA'
              )}
            </div>
            <span className="absolute bottom-0 right-0 w-2.5 h-2.5 bg-emerald-500 rounded-full ring-2 ring-slate-950" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-xs font-semibold text-slate-200 truncate">{user?.name || 'Security Analyst'}</p>
            <div className="flex items-center gap-1 text-[11px] text-emerald-400 font-mono">
              <Circle className="w-2 h-2 fill-current animate-pulse-subtle" />
              <span>Online</span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
};
