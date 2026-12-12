import { useEffect, useState, useCallback } from 'react';
import Sidebar from '../components/Sidebar';
import StatCard from '../components/StatCard';
import LiveFeed from '../components/LiveFeed';
import CategoryChart from '../components/CategoryChart';
import TimelineChart from '../components/TimelineChart';
import http from '../api/http';

export default function Dashboard() {
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState(null);
  const [loadError, setLoadError] = useState('');
  const [tryBusy, setTryBusy] = useState(false);
  const [tryNotice, setTryNotice] = useState('');
  const [paused, setPaused] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const [logsRes, statsRes] = await Promise.all([
        http.get('/api/dashboard/logs?limit=100'),
        http.get('/api/dashboard/stats'),
      ]);
      setLogs(logsRes.data.logs);
      setStats(statsRes.data);
      setLoadError('');
    } catch {
      setLoadError('Could not reach the ThreatGate API on port 4000. Is WebApiServer running?');
    }
  }, []);

  useEffect(() => {
    loadAll();
    if (paused) return;
    const timer = setInterval(loadAll, 3000);
    return () => clearInterval(timer);
  }, [loadAll, paused]);

  async function handleRunTryMode() {
    setTryBusy(true);
    setTryNotice('');
    try {
      const { data } = await http.post('/api/waf/try-mode', { count: 500 });
      setTryNotice(
        `Try Mode completed: ${data.processedCount} requests (${data.allowedCount} allowed, ${data.blockedCount} blocked) in ${data.elapsedMs} ms.`
      );
      await loadAll();
    } catch (err) {
      setLoadError(err.response?.data?.error || 'Could not run Try Mode.');
    } finally {
      setTryBusy(false);
    }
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
            <h1 className="text-xl font-semibold tracking-tight">Security Overview</h1>
            <p className="text-sm text-muted">Real-time OWASP CRS telemetry across your organization.</p>
          </div>
          <button
            onClick={handleRunTryMode}
            disabled={tryBusy}
            className="bg-gradient-to-r from-brand to-accent hover:opacity-90 disabled:opacity-60 text-base font-semibold rounded-lg px-4 py-2 text-xs transition-all shadow-glow"
          >
            {tryBusy ? 'Generating 500 requests…' : '⚡ Run Try Mode (500 Requests)'}
          </button>
        </div>

        {tryNotice && (
          <div className="text-sm text-safe bg-safe/10 border border-safe/30 rounded-xl px-4 py-2.5">
            {tryNotice}
          </div>
        )}

        {loadError && (
          <div className="text-sm text-warn bg-warn/10 border border-warn/30 rounded-xl px-4 py-2.5">
            {loadError}
          </div>
        )}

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
            accent="text-safe"
            barColor="bg-safe"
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

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 h-64">
          <CategoryChart data={stats?.byCategory || []} />
          <TimelineChart data={stats?.timeline || []} />
        </div>

        <div className="h-[460px]">
          <LiveFeed
            logs={logs}
            paused={paused}
            onTogglePause={() => setPaused((p) => !p)}
            onRefresh={loadAll}
          />
        </div>
      </main>
    </div>
  );
}
