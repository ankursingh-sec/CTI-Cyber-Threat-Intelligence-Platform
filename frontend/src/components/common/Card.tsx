import React from 'react';

interface CardProps {
  children: React.ReactNode;
  title?: React.ReactNode;
  subtitle?: string;
  headerAction?: React.ReactNode;
  className?: string;
  headerClassName?: string;
  glow?: 'blue' | 'red' | 'orange' | 'purple' | 'none';
}

export const Card: React.FC<CardProps> = ({
  children,
  title,
  subtitle,
  headerAction,
  className = '',
  headerClassName = '',
  glow = 'none',
}) => {
  const getGlowStyle = () => {
    switch (glow) {
      case 'blue':
        return 'subtle-glow border-blue-500/20';
      case 'red':
        return 'subtle-glow-red border-red-500/20';
      case 'orange':
        return 'subtle-glow-orange border-orange-500/20';
      case 'purple':
        return 'subtle-glow-purple border-purple-500/20';
      default:
        return 'border-slate-800/80';
    }
  };

  return (
    <div
      className={`bg-slate-900/90 rounded-xl border transition-all duration-200 ${getGlowStyle()} ${className}`}
    >
      {(title || headerAction) && (
        <div
          className={`flex items-center justify-between px-5 py-4 border-b border-slate-800/80 ${headerClassName}`}
        >
          <div>
            {typeof title === 'string' ? (
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                {title}
              </h3>
            ) : (
              title
            )}
            {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {headerAction && <div className="shrink-0">{headerAction}</div>}
        </div>
      )}
      <div className="p-5">{children}</div>
    </div>
  );
};
