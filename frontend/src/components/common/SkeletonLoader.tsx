import React from 'react';

interface SkeletonProps {
  type?: 'card' | 'table' | 'text' | 'stat';
  rows?: number;
}

export const SkeletonLoader: React.FC<SkeletonProps> = ({ type = 'card', rows = 3 }) => {
  if (type === 'stat') {
    return (
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="bg-slate-900 border border-slate-800 rounded-xl p-5 animate-pulse">
            <div className="h-4 bg-slate-800 rounded w-1/2 mb-3"></div>
            <div className="h-8 bg-slate-800 rounded w-3/4 mb-2"></div>
            <div className="h-3 bg-slate-800/60 rounded w-1/3"></div>
          </div>
        ))}
      </div>
    );
  }

  if (type === 'table') {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 animate-pulse space-y-3">
        <div className="h-8 bg-slate-800 rounded w-full"></div>
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="h-10 bg-slate-800/60 rounded w-full"></div>
        ))}
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 animate-pulse space-y-3">
      <div className="h-5 bg-slate-800 rounded w-1/3"></div>
      <div className="h-4 bg-slate-800/60 rounded w-3/4"></div>
      <div className="h-4 bg-slate-800/60 rounded w-1/2"></div>
    </div>
  );
};
