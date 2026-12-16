import { useEffect, useState, useCallback } from 'react';
import Sidebar from '../components/Sidebar';
import StatCard from '../components/StatCard';
import LiveFeed from '../components/LiveFeed';
import CategoryChart from '../components/CategoryChart';
import TimelineChart from '../components/TimelineChart';
import { LoadingSkeleton, ErrorRetryBanner } from '../components/ui/LoadingState';
import { useToast } from '../context/ToastContext';
import { exportRowsToCsv, exportJsonFile } from '../utils/exportData';
import http from '../api/http';

export default function Dashboard() {
  const { addToast } = useToast();
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState(null);
  const [dbTables, setDbTables] = useState(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [tryBusy, setTryBusy] = useState(false);
  const [paused, setPaused] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [logsRes, statsRes, tablesRes] = await Promise.all([
        http.get('/api/dashboard/logs?limit=200'),
        http.get('/api/dashboard/stats'),
        http.get('/api/dashboard/tables').catch(() => ({ data: null })),
      ]);
      setLogs(logsRes.data.logs);
      setStats(statsRes.data);
      if (tablesRes?.data && Array.isArray(tablesRes.data.tables)) {
        setDbTables(tablesRes.data);
      }
      setLoadError('');
    } catch {
      setLoadError('Could not reach the ThreatGate API. Backend may be waking up — click Retry.');
    } finally {
      setInitialLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    let timerId;

    async function poll() {
      await loadAll();
      if (!cancelled && !paused) {
        timerId = setTimeout(poll, 10000);
      }
    }

    poll();
    return () => {
      cancelled = true;
      clearTimeout(timerId);
    };
  }, [loadAll, paused]);

  async function handleRunTryMode() {
    setTryBusy(true);
    try {
      const { data } = await http.post('/api/waf/try-mode', { count: 500 });
      addToast(
        `Try Mode processed ${data.processedCount} requests (${data.allowedCount} allowed, ${data.blockedCount} blocked) in ${data.elapsedMs} ms.`,
        'success'
      );
      await loadAll();
    } catch (err) {
      const msg = err.response?.data?.error || 'Could not run Try Mode.';
      setLoadError(msg);
      addToast(msg, 'error');
    } finally {
      setTryBusy(false);
    }
  }

  function handleExportCsv() {
    exportRowsToCsv(
      ['id', 'ip_address', 'method', 'path', 'category', 'risk_score', 'action', 'user_agent', 'created_at'],
      logs,
      'threatgate-audit-logs.csv'
    );
    addToast(`Exported ${logs.length} audit log(s) to CSV.`, 'success');
  }

  function handleExportJson() {
    exportJsonFile({ exportedAt: new Date().toISOString(), stats, logs }, 'threatgate-audit-report.json');
    addToast(`Exported dashboard stats & ${logs.length} log(s) to JSON.`, 'success');
  }

  const blockRate =
    stats && stats.totalRequests > 0
      ? `${((stats.totalBlocked / stats.totalRequests) * 100).toFixed(1)}% block rate`
      : null;

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />

      <main className="flex-1 p-6 space-y-5 max-w-[1440px]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-mono font-bold tracking-tight">Security Overview</h1>
            <p className="text-sm text-muted">Real-time OWASP CRS telemetry across your organization.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportCsv}
              disabled={logs.length === 0}
              className="px-3 py-2 rounded-lg border border-border bg-surface hover:border-brand/50 disabled:opacity-40 text-xs font-mono text-ink transition-colors"
            >
              Export CSV
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              disabled={logs.length === 0}
              className="px-3 py-2 rounded-lg border border-border bg-surface hover:border-accent/50 disabled:opacity-40 text-xs font-mono text-accent transition-colors"
            >
              Export JSON
            </button>
            <button
              onClick={handleRunTryMode}
              disabled={tryBusy}
              className="bg-brand hover:bg-brand/90 disabled:opacity-60 text-[#030806] font-mono font-bold rounded-lg px-4 py-2 text-xs transition-all shadow-glow"
            >
              {tryBusy ? 'Generating 500 requests…' : '⚡ Run Try Mode (500 Requests)'}
            </button>
          </div>
        </div>

        <ErrorRetryBanner message={loadError} onRetry={loadAll} />

        {initialLoading && !stats ? (
          <LoadingSkeleton rows={5} label="Fetching live WAF metrics from JDBC…" />
        ) : (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <StatCard
                label="Total requests"
                value={stats?.totalRequests ?? '—'}
                barColor="bg-brand"
                hint="All inspected traffic"
              />
              <StatCard
                label="Blocked"
                value={stats?.totalBlocked ?? '—'}
                accent="text-danger"
                barColor="bg-danger"
                hint={blockRate}
              />
              <StatCard
                label="Allowed"
                value={stats?.totalAllowed ?? '—'}
                accent="text-brand"
                barColor="bg-brand"
                hint="Clean HTTP 200"
              />
              <StatCard
                label="Active IP blocks"
                value={stats?.activeBlockedIps ?? '—'}
                accent="text-warn"
                barColor="bg-warn"
                hint="Auto & manual bans"
              />
            </div>

            {dbTables && Array.isArray(dbTables.tables) && (
              <section
                aria-label="MySQL Database Schema"
                className="rounded-xl border border-border bg-surface/90 px-4 py-3 flex flex-col gap-2.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="h-2 w-2 rounded-full bg-brand shadow-[0_0_8px_#00FF66]" />
                    <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-ink">
                      MySQL Database Tables
                    </h2>
                  </div>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-brand/15 text-brand border border-brand/35">
                    {dbTables.tableCount} tables • {dbTables.database}
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-2.5">
                  {dbTables.tables.map((tbl) => (
                    <div
                      key={tbl.name}
                      className="rounded-lg border border-border bg-base/70 px-3 py-2 flex items-center justify-between"
                    >
                      <span className="text-xs font-mono text-ink truncate">{tbl.name}</span>
                      <span className="text-xs font-mono font-bold text-brand ml-2">{tbl.rows}</span>
                    </div>
                  ))}
                </div>
              </section>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 h-64">
              <CategoryChart data={stats?.byCategory || []} />
              <TimelineChart data={stats?.timeline || []} />
            </div>

            <div className="h-[500px]">
              <LiveFeed
                logs={logs}
                paused={paused}
                onTogglePause={() => setPaused((p) => !p)}
                onRefresh={loadAll}
              />
            </div>
          </>
        )}
      </main>
    </div>
  );
}
