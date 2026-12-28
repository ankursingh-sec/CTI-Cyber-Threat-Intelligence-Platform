import React from 'react';

export interface Column<T> {
  key: string;
  header: string;
  render: (item: T) => React.ReactNode;
  className?: string;
}

interface TableProps<T> {
  columns: Column<T>[];
  data: T[];
  keyExtractor: (item: T) => string;
  onRowClick?: (item: T) => void;
  emptyMessage?: string;
  mobileCardRender?: (item: T) => React.ReactNode;
}

export function Table<T>({
  columns,
  data,
  keyExtractor,
  onRowClick,
  emptyMessage = 'No data available',
  mobileCardRender,
}: TableProps<T>) {
  if (data.length === 0) {
    return (
      <div className="py-8 text-center text-slate-400 font-mono text-sm border border-slate-800/80 rounded-xl bg-slate-900/50">
        {emptyMessage}
      </div>
    );
  }

  return (
    <>
      {/* Mobile Stacked Cards view (if mobileCardRender provided or default fallback) */}
      <div className="md:hidden space-y-3">
        {data.map((item) => {
          const key = keyExtractor(item);
          return (
            <div
              key={key}
              onClick={() => onRowClick && onRowClick(item)}
              className={`p-4 bg-slate-900/90 rounded-lg border border-slate-800 transition-all ${
                onRowClick ? 'active:bg-slate-800/80 cursor-pointer' : ''
              }`}
            >
              {mobileCardRender ? (
                mobileCardRender(item)
              ) : (
                <div className="space-y-2">
                  {columns.map((col) => (
                    <div key={col.key} className="flex justify-between items-center text-sm">
                      <span className="text-xs font-mono text-slate-400">{col.header}:</span>
                      <div className="text-right font-medium">{col.render(item)}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Desktop Table View */}
      <div className="hidden md:block w-full overflow-x-auto rounded-xl border border-slate-800/80 bg-slate-900/90">
        <table className="w-full text-left text-sm border-collapse">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/60 text-xs font-mono text-slate-400 uppercase tracking-wider">
              {columns.map((col) => (
                <th key={col.key} className={`px-4 py-3.5 ${col.className || ''}`}>
                  {col.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {data.map((item) => {
              const key = keyExtractor(item);
              return (
                <tr
                  key={key}
                  onClick={() => onRowClick && onRowClick(item)}
                  className={`transition-colors hover:bg-slate-800/50 ${
                    onRowClick ? 'cursor-pointer' : ''
                  }`}
                >
                  {columns.map((col) => (
                    <td key={col.key} className={`px-4 py-3.5 text-slate-200 ${col.className || ''}`}>
                      {col.render(item)}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
