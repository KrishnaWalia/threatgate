import { memo, useMemo } from 'react';

const CATEGORY_LABEL = {
  sqli: 'SQLi',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  brute_force: 'Brute Force',
  none: 'Normal',
};

const CATEGORY_COLOR = {
  sqli: '#FF2E54',
  xss: '#FFB800',
  path_traversal: '#00E5FF',
  brute_force: '#A855F7',
  none: '#00FF66',
};

const CategoryChart = memo(function CategoryChart({ data = [] }) {
  const rows = useMemo(() => {
    const max = Math.max(1, ...data.map((d) => Number(d.count) || 0));
    return data.map((d) => {
      const count = Number(d.count) || 0;
      return {
        key: d.category,
        name: CATEGORY_LABEL[d.category] || d.category,
        count,
        pct: Math.max(3, Math.round((count / max) * 100)),
        color: CATEGORY_COLOR[d.category] || '#6D9B82',
      };
    });
  }, [data]);

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-medium font-mono text-ink">Attacks by category (24h)</h2>
        <span className="text-[11px] font-mono text-brand/80">[pure-svg]</span>
      </div>

      {rows.length === 0 ? (
        <div className="flex-1 flex items-center justify-center text-xs font-mono text-muted">
          No 24h traffic recorded yet.
        </div>
      ) : (
        <div className="flex-1 flex flex-col justify-center space-y-3 overflow-y-auto scroll-thin pr-1">
          {rows.map((row) => (
            <div key={row.key} className="space-y-1">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-ink">{row.name}</span>
                <span className="text-muted">{row.count.toLocaleString()}</span>
              </div>
              <div className="h-2.5 w-full bg-base/80 rounded-full overflow-hidden border border-border/70">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{ width: `${row.pct}%`, backgroundColor: row.color }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
});

export default CategoryChart;
