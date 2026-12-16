import { useState, useMemo, useRef, useEffect, memo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useDebounce } from '../hooks/useDebounce';
import Tabs from './ui/Tabs';
import IpIntelModal from './ui/IpIntelModal';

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
  path_traversal: 'bg-accent/15 text-accent border-accent/30',
  brute_force: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
  none: 'bg-brand/15 text-brand border-brand/25',
};

const VIEW_TABS = [
  { id: 'pagination', label: 'Pages' },
  { id: 'infinite', label: 'Infinite Scroll' },
];

function formatTime(ts) {
  try {
    return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return ts;
  }
}

const FeedRow = memo(function FeedRow({ log, isOpen, onToggle, onInspect, onLookupIp }) {
  const isBlocked = log.action === 'blocked';
  return (
    <div className="transition-colors hover:bg-surface2/40">
      <button
        type="button"
        onClick={() => onToggle(log.id)}
        className="w-full text-left px-4 py-2.5 flex items-center gap-3 text-sm"
      >
        <span className="text-muted font-mono text-xs w-20 shrink-0">{formatTime(log.created_at)}</span>
        <span className="font-mono text-xs text-accent w-28 shrink-0 truncate">{log.ip_address}</span>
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
        <span
          className={`text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded border ${
            isBlocked
              ? 'bg-danger/15 text-danger border-danger/30'
              : 'bg-brand/15 text-brand border-brand/30'
          }`}
        >
          {log.action}
        </span>
      </button>

      {isOpen && (
        <div className="px-4 pb-3 pt-1.5 bg-base/60 border-t border-border/50 text-xs font-mono flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1 text-muted">
            <div>
              <span className="text-ink">Full Path:</span> {log.path}
            </div>
            {(log.request_body || log.method !== 'GET') && (
              <div>
                <span className="text-ink">Body:</span> {log.request_body || '(empty)'}
              </div>
            )}
            <div className="flex flex-wrap gap-4">
              <span><span className="text-ink">User-Agent:</span> {log.user_agent || '—'}</span>
              <span><span className="text-ink">Matched Rule:</span> {log.matched_rule_id ?? 'None (Brute-Force/Policy)'}</span>
              <span><span className="text-ink">Log ID:</span> #{log.id}</span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onLookupIp(log.ip_address)}
              className="px-3 py-1.5 rounded-lg bg-accent/15 hover:bg-accent/25 text-accent border border-accent/30 transition-colors"
            >
              🌍 IP Intel (API)
            </button>
            <button
              type="button"
              onClick={() => onInspect(log)}
              className="px-3 py-1.5 rounded-lg bg-brand/15 hover:bg-brand/25 text-brand border border-brand/30 transition-colors"
            >
              Re-test in Inspector →
            </button>
          </div>
        </div>
      )}
    </div>
  );
});

export default function LiveFeed({ logs, paused, onTogglePause, onRefresh }) {
  const navigate = useNavigate();
  const searchInputRef = useRef(null);

  const [search, setSearch] = useState('');
  const debouncedSearch = useDebounce(search, 300);

  const [actionFilter, setActionFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [sortBy, setSortBy] = useState('newest');
  const [viewMode, setViewMode] = useState('pagination');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(15);
  const [infiniteCount, setInfiniteCount] = useState(20);
  const [expandedId, setExpandedId] = useState(null);
  const [intelIp, setIntelIp] = useState(null);

  useEffect(() => {
    function handleSlashKey(e) {
      if (e.key === '/' && document.activeElement?.tagName !== 'INPUT' && document.activeElement?.tagName !== 'TEXTAREA') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    }
    document.addEventListener('keydown', handleSlashKey);
    return () => document.removeEventListener('keydown', handleSlashKey);
  }, []);

  useEffect(() => {
    setPage(1);
    setInfiniteCount(20);
  }, [debouncedSearch, actionFilter, categoryFilter, sortBy, pageSize]);

  const processed = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const filtered = logs.filter((log) => {
      if (actionFilter !== 'all' && log.action !== actionFilter) return false;
      if (categoryFilter !== 'all' && log.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        (log.path || '').toLowerCase().includes(q) ||
        (log.ip_address || '').toLowerCase().includes(q) ||
        (log.user_agent || '').toLowerCase().includes(q)
      );
    });

    const copy = [...filtered];
    copy.sort((a, b) => {
      if (sortBy === 'oldest') return Number(a.id) - Number(b.id);
      if (sortBy === 'risk_desc') return Number(b.risk_score) - Number(a.risk_score);
      if (sortBy === 'risk_asc') return Number(a.risk_score) - Number(b.risk_score);
      if (sortBy === 'ip_asc') return String(a.ip_address).localeCompare(String(b.ip_address));
      return Number(b.id) - Number(a.id);
    });
    return copy;
  }, [logs, debouncedSearch, actionFilter, categoryFilter, sortBy]);

  const totalPages = Math.max(1, Math.ceil(processed.length / pageSize));
  const safePage = Math.min(page, totalPages);

  const visibleRows = useMemo(() => {
    if (viewMode === 'infinite') {
      return processed.slice(0, infiniteCount);
    }
    const start = (safePage - 1) * pageSize;
    return processed.slice(start, start + pageSize);
  }, [processed, viewMode, infiniteCount, safePage, pageSize]);

  function handleScroll(e) {
    if (viewMode !== 'infinite') return;
    const el = e.currentTarget;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 40) {
      setInfiniteCount((prev) => Math.min(processed.length, prev + 20));
    }
  }

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl flex flex-col h-full overflow-hidden">
      <div className="px-4 py-3 border-b border-border flex flex-wrap items-center justify-between gap-2.5 bg-surface2/40">
        <div className="flex items-center gap-2.5">
          <h2 className="text-sm font-mono font-semibold">Live request feed</h2>
          <span className="text-xs font-mono text-muted">({processed.length}/{logs.length})</span>
          {search !== debouncedSearch && (
            <span className="text-[10px] font-mono text-warn">debouncing…</span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={searchInputRef}
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Press '/' to search…"
            className="bg-base/80 border border-border rounded-lg px-2.5 py-1 text-xs font-mono text-ink placeholder:text-muted focus:outline-none focus:ring-1 focus:ring-brand w-40"
          />

          <select
            aria-label="Filter by action"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            className="bg-base/80 border border-border rounded-lg px-2 py-1 text-xs font-mono text-ink"
          >
            <option value="all">Action: All</option>
            <option value="blocked">Blocked</option>
            <option value="allowed">Allowed</option>
          </select>

          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="bg-base/80 border border-border rounded-lg px-2 py-1 text-xs font-mono text-ink"
          >
            <option value="all">Category: All</option>
            <option value="sqli">SQL Injection</option>
            <option value="xss">XSS</option>
            <option value="path_traversal">Path Traversal</option>
            <option value="brute_force">Brute Force</option>
            <option value="none">Normal</option>
          </select>

          <select
            aria-label="Sort requests"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="bg-base/80 border border-border rounded-lg px-2 py-1 text-xs font-mono text-ink"
          >
            <option value="newest">Sort: Newest</option>
            <option value="oldest">Sort: Oldest</option>
            <option value="risk_desc">Sort: Risk High→Low</option>
            <option value="risk_asc">Sort: Risk Low→High</option>
            <option value="ip_asc">Sort: IP A→Z</option>
          </select>

          <Tabs tabs={VIEW_TABS} activeTab={viewMode} onChange={setViewMode} ariaLabel="Feed pagination mode" />

          <button
            type="button"
            onClick={onTogglePause}
            className={`flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-lg border transition-colors ${
              paused
                ? 'border-warn/40 bg-warn/10 text-warn'
                : 'border-brand/40 bg-brand/10 text-brand'
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${paused ? 'bg-warn' : 'bg-brand animate-pulse'}`} />
            {paused ? 'paused' : 'live 3s'}
          </button>

          <button
            type="button"
            onClick={onRefresh}
            aria-label="Refresh feed"
            className="text-xs font-mono px-2.5 py-1 rounded-lg border border-border bg-base/70 hover:bg-surface2 text-muted hover:text-ink transition-colors"
          >
            ↻
          </button>
        </div>
      </div>

      <div
        onScroll={handleScroll}
        className="overflow-y-auto scroll-thin flex-1 divide-y divide-border/70"
      >
        {visibleRows.length === 0 && (
          <p className="text-sm text-muted px-4 py-8 text-center font-mono">
            {logs.length === 0
              ? "No requests yet. Click 'Run Try Mode (500 Requests)' or use Inspect Request."
              : 'No requests match your current search/filter.'}
          </p>
        )}

        {visibleRows.map((log) => (
          <FeedRow
            key={log.id}
            log={log}
            isOpen={expandedId === log.id}
            onToggle={(id) => setExpandedId((prev) => (prev === id ? null : id))}
            onLookupIp={(ip) => setIntelIp(ip)}
            onInspect={(item) =>
              navigate('/inspect', {
                state: {
                  ip_address: item.ip_address,
                  method: item.method,
                  path: item.path,
                  body: item.request_body || '',
                  user_agent: item.user_agent || 'threatgate-web/1.0',
                },
              })
            }
          />
        ))}

        {viewMode === 'infinite' && visibleRows.length < processed.length && (
          <div className="px-4 py-3 text-center text-xs font-mono text-brand">
            Scroll down to load more ({visibleRows.length} of {processed.length})…
          </div>
        )}
      </div>

      {viewMode === 'pagination' && processed.length > 0 && (
        <div className="px-4 py-2 border-t border-border bg-base/60 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-muted">
            <span>
              Page <strong className="text-ink">{safePage}</strong> of <strong className="text-ink">{totalPages}</strong>
            </span>
            <select
              aria-label="Rows per page"
              value={pageSize}
              onChange={(e) => setPageSize(Number(e.target.value))}
              className="bg-surface2 border border-border rounded px-1.5 py-0.5 text-ink"
            >
              <option value={15}>15 / page</option>
              <option value={30}>30 / page</option>
              <option value={50}>50 / page</option>
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-2.5 py-1 rounded border border-border bg-surface hover:bg-surface2 disabled:opacity-40"
            >
              ← Prev
            </button>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 rounded border border-border bg-surface hover:bg-surface2 disabled:opacity-40"
            >
              Next →
            </button>
          </div>
        </div>
      )}

      <IpIntelModal ip={intelIp} onClose={() => setIntelIp(null)} />
    </div>
  );
}
