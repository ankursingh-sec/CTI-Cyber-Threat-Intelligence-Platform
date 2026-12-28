import React from 'react';
import { NavLink } from 'react-router-dom';
import { LayoutDashboard, Search, Users, Bug, Sliders } from 'lucide-react';

const mobileNavItems = [
  { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { name: 'IOC Search', path: '/ioc', icon: Search },
  { name: 'Actors', path: '/threat-actors', icon: Users },
  { name: 'Malware', path: '/malware', icon: Bug },
  { name: 'Settings', path: '/settings', icon: Sliders },
];

export const MobileNav: React.FC = () => {
  return (
    <nav className="md:hidden fixed bottom-0 left-0 right-0 z-40 bg-slate-950/95 backdrop-blur-lg border-t border-slate-800/90 px-2 py-1.5 flex items-center justify-around shadow-2xl">
      {mobileNavItems.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.path}
            to={item.path}
            className={({ isActive }) =>
              `flex flex-col items-center justify-center py-1.5 px-3 rounded-xl min-h-[48px] min-w-[56px] transition-all ${
                isActive
                  ? 'text-blue-400 font-bold bg-blue-600/10'
                  : 'text-slate-400 hover:text-slate-200'
              }`
            }
          >
            <Icon className="w-5 h-5 mb-1" />
            <span className="text-[10px] font-medium tracking-tight">{item.name}</span>
          </NavLink>
        );
      })}
    </nav>
  );
};
