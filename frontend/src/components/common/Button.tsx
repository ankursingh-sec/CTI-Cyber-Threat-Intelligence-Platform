import React from 'react';
import { Loader2 } from 'lucide-react';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'outline' | 'danger' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
  isLoading?: boolean;
  icon?: React.ReactNode;
}

export const Button: React.FC<ButtonProps> = ({
  children,
  variant = 'primary',
  size = 'md',
  isLoading = false,
  icon,
  className = '',
  disabled,
  ...props
}) => {
  const getVariantStyles = () => {
    switch (variant) {
      case 'primary':
        return 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/50 shadow-md shadow-blue-900/30 active:bg-blue-700';
      case 'secondary':
        return 'bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700 active:bg-slate-800';
      case 'outline':
        return 'bg-transparent border-slate-700 hover:border-slate-500 text-slate-300 hover:text-white active:bg-slate-800/50';
      case 'danger':
        return 'bg-red-600 hover:bg-red-500 text-white border-red-500/50 shadow-md shadow-red-900/30 active:bg-red-700';
      case 'ghost':
        return 'bg-transparent border-transparent text-slate-400 hover:text-slate-100 hover:bg-slate-800/60';
    }
  };

  const getSizeStyles = () => {
    switch (size) {
      case 'sm':
        return 'px-3 py-1.5 text-xs min-h-[36px] min-w-[36px]';
      case 'lg':
        return 'px-6 py-3 text-base min-h-[48px]';
      default:
        return 'px-4 py-2.5 text-sm min-h-[44px]'; // 44px touch target standard
    }
  };

  return (
    <button
      disabled={disabled || isLoading}
      className={`inline-flex items-center justify-center gap-2 rounded-lg font-medium border transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-blue-500/50 disabled:opacity-50 disabled:cursor-not-allowed ${getVariantStyles()} ${getSizeStyles()} ${className}`}
      {...props}
    >
      {isLoading ? (
        <Loader2 className="w-4 h-4 animate-spin text-current" />
      ) : icon ? (
        <span className="shrink-0">{icon}</span>
      ) : null}
      <span>{children}</span>
    </button>
  );
};
