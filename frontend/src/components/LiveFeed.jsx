import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const CATEGORY_LABEL = {
  sqli: 'SQL Injection',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  brute_force: 'Brute Force',
  none: 'Normal',
};

const CATEGORY_BADGE = {
  sqli: 'bg-danger/15 text-danger border-danger/30',
  xss: 'bg-warn/15 text-warn border-warn/30',
  path_traversal: 'bg-brand/15 text-brand border-brand/30',
  brute_force: 'bg-accent/15 text-accent border-accent/30',
  none: 'bg-safe/15 text-safe border-safe/25',
};

function Badge({ action }) {
  const isBlocked = action === 'blocked';
  return (
    <span
      className={`text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded border ${
        isBlocked
          ? 'bg-danger/15 text-danger border-danger/30'
          : 'bg-safe/15 text-safe border-safe/30'
      }`}
    >
      {action}
    </span>
  );
}

function formatTime(ts) {
  try {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return ts;
  }
}

export default function LiveFeed({ logs, paused, onTogglePause, onRefresh }) {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [expandedId, setExpandedId] = useState(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((log) => {
      if (actionFilter !== 'all' && log.action !== actionFilter) return false;
      if (categoryFilter !== 'all' && log.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        (log.path || '').toLowerCase().includes(q) ||
        (log.ip_address || '').toLowerCase().includes(q) ||
        (log.user_agent || '').toLowerCase().includes(q)
      );
    });
  }, [logs, search, actionFilter, categoryFilter]);

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl flex flex-col h-full overflow-hidden">
      <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-3 bg-surface2/40">
        <div className="flex items-center gap-3">
          <h2 className="text-sm font-semibold">Live request feed</h2>
          <span className="text-xs font-mono text-muted">({filtered.length}/{logs.length})</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search path, IP, UA…"
            className="bg-base/80 border border-border rounded-lg px-2.5 py-1 text-xs font-mono text-ink placeholder:text-muted focus:outline-none focus:ring-1 focus:ring-brand w-44"
          />

          <div className="flex rounded-lg border border-border overflow-hidden text-[11px] font-mono">
            {['all', 'blocked', 'allowed'].map((act) => (
              <button
                key={act}
                type="button"
                onClick={() => setActionFilter(act)}
                className={`px-2.5 py-1 capitalize transition-colors ${
                  actionFilter === act
                    ? 'bg-brand/20 text-brand'
                    : 'bg-base/60 text-muted hover:text-ink'
                }`}
              >
                {act}
              </button>
            ))}
          </div>

          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-base/80 border border-border rounded-lg px-2 py-1 text-xs font-mono text-ink focus:outline-none"
          >
            <option value="all">All categories</option>
            <option value="sqli">SQL Injection</option>
            <option value="xss">XSS</option>
            <option value="path_traversal">Path Traversal</option>
            <option value="brute_force">Brute Force</option>
            <option value="none">Normal</option>
          </select>

          <button
            type="button"
            onClick={onTogglePause}
            className={`flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-lg border transition-colors ${
              paused
                ? 'border-warn/40 bg-warn/10 text-warn'
                : 'border-safe/40 bg-safe/10 text-safe'
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${paused ? 'bg-warn' : 'bg-safe animate-pulse'}`} />
            {paused ? 'paused' : 'live 3s'}
          </button>

          <button
            type="button"
            onClick={onRefresh}
            className="text-xs font-mono px-2.5 py-1 rounded-lg border border-border bg-base/70 hover:bg-surface2 text-muted hover:text-ink transition-colors"
          >
            ↻
          </button>
        </div>
      </div>

      <div className="overflow-y-auto scroll-thin flex-1 divide-y divide-border/70">
        {filtered.length === 0 && (
          <p className="text-sm text-muted px-4 py-8 text-center">
            {logs.length === 0
              ? "No requests yet. Click 'Run Try Mode (500 Requests)' or use Inspect Request."
              : 'No requests match your current search/filter.'}
          </p>
        )}

        {filtered.map((log) => {
          const isOpen = expandedId === log.id;
          return (
            <div key={log.id} className="transition-colors hover:bg-surface2/40">
              <button
                type="button"
                onClick={() => setExpandedId(isOpen ? null : log.id)}
                className="w-full text-left px-4 py-2.5 flex items-center gap-3 text-sm"
              >
                <span className="text-muted font-mono text-xs w-20 shrink-0">{formatTime(log.created_at)}</span>
                <span className="font-mono text-xs text-brand w-28 shrink-0 truncate">{log.ip_address}</span>
                <span className="font-mono text-xs text-muted w-12 shrink-0">{log.method}</span>
                <span className="font-mono truncate flex-1 text-ink/90">{log.path}</span>
                <span
                  className={`text-[10px] font-mono px-2 py-0.5 rounded border shrink-0 ${
                    CATEGORY_BADGE[log.category] || 'bg-surface2 text-muted border-border'
                  }`}
                >
                  {CATEGORY_LABEL[log.category] || log.category}
                </span>
                <span className="text-xs font-mono w-9 shrink-0 text-right text-muted">{log.risk_score}</span>
                <Badge action={log.action} />
              </button>

              {isOpen && (
                <div className="px-4 pb-3 pt-1 bg-base/50 border-t border-border/50 text-xs font-mono flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 text-muted">
                    <div>
                      <span className="text-ink">Full Path:</span> {log.path}
                    </div>
                    <div className="flex flex-wrap gap-4">
                      <span><span className="text-ink">User-Agent:</span> {log.user_agent || '—'}</span>
                      <span><span className="text-ink">Matched Rule:</span> {log.matched_rule_id ?? 'None (Brute-Force/Policy)'}</span>
                      <span><span className="text-ink">Log ID:</span> #{log.id}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      navigate('/inspect', {
                        state: {
                          ip_address: log.ip_address,
                          method: log.method,
                          path: log.path,
                          user_agent: log.user_agent || 'threatgate-web/1.0',
                        },
                      })
                    }
                    className="px-3 py-1.5 rounded-lg bg-brand/15 hover:bg-brand/25 text-brand border border-brand/30 transition-colors"
                  >
                    Re-test in Inspector →
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
