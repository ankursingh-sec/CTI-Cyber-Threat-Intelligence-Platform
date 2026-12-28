import React from 'react';
import { RiskLevel } from '../../types';

interface BadgeProps {
  level: RiskLevel | string;
  variant?: 'solid' | 'outline' | 'subtle';
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const Badge: React.FC<BadgeProps> = ({
  level,
  variant = 'solid',
  size = 'md',
  className = '',
}) => {
  const normLevel = level.toUpperCase();

  const getColorStyles = () => {
    switch (normLevel) {
      case 'CRITICAL':
        return variant === 'solid'
          ? 'bg-red-950/80 text-red-400 border-red-800/80 subtle-glow-red'
          : 'bg-red-500/10 text-red-400 border-red-500/30';
      case 'HIGH':
        return variant === 'solid'
          ? 'bg-orange-950/80 text-orange-400 border-orange-800/80 subtle-glow-orange'
          : 'bg-orange-500/10 text-orange-400 border-orange-500/30';
      case 'MEDIUM':
        return variant === 'solid'
          ? 'bg-amber-950/80 text-amber-400 border-amber-800/80'
          : 'bg-amber-500/10 text-amber-400 border-amber-500/30';
      case 'LOW':
        return variant === 'solid'
          ? 'bg-cyan-950/80 text-cyan-400 border-cyan-800/80'
          : 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';
      case 'CLEAN':
      case 'PUBLISHED':
        return variant === 'solid'
          ? 'bg-emerald-950/80 text-emerald-400 border-emerald-800/80'
          : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
      default:
        return 'bg-slate-800 text-slate-300 border-slate-700';
    }
  };

  const getSizeStyles = () => {
    switch (size) {
      case 'sm':
        return 'px-2 py-0.5 text-xs font-semibold';
      case 'lg':
        return 'px-3.5 py-1 text-sm font-bold tracking-wider';
      default:
        return 'px-2.5 py-1 text-xs font-semibold tracking-wide';
    }
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-mono uppercase transition-colors ${getColorStyles()} ${getSizeStyles()} ${className}`}
    >
      <span className="w-1.5 h-1.5 rounded-full bg-current opacity-80" />
      {level}
    </span>
  );
};
