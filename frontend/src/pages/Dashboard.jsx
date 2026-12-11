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

  const loadAll = useCallback(async () => {
    try {
      const [logsRes, statsRes] = await Promise.all([
        http.get('/api/dashboard/logs?limit=50'),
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
    const timer = setInterval(loadAll, 3000);
    return () => clearInterval(timer);
  }, [loadAll]);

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

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />

      <main className="flex-1 p-6 space-y-5 max-w-[1400px]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold">Live Feed</h1>
            <p className="text-sm text-muted">Real-time request decisions across your org.</p>
          </div>
          <button
            onClick={handleRunTryMode}
            disabled={tryBusy}
            className="bg-brand hover:bg-brand/90 disabled:opacity-60 text-base font-medium rounded-md px-3.5 py-2 text-xs transition-colors"
          >
            {tryBusy ? 'Generating 500 requests…' : 'Run Try Mode (500 Requests)'}
          </button>
        </div>

        {tryNotice && (
          <div className="text-sm text-safe bg-safe/10 border border-safe/30 rounded-md px-3 py-2">
            {tryNotice}
          </div>
        )}

        {loadError && (
          <div className="text-sm text-warn bg-warn/10 border border-warn/30 rounded-md px-3 py-2">
            {loadError}
          </div>
        )}

        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <StatCard label="Total requests" value={stats?.totalRequests ?? '—'} />
          <StatCard label="Blocked" value={stats?.totalBlocked ?? '—'} accent="text-danger" />
          <StatCard label="Allowed" value={stats?.totalAllowed ?? '—'} accent="text-safe" />
          <StatCard label="Active IP blocks" value={stats?.activeBlockedIps ?? '—'} accent="text-warn" />
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 h-64">
          <CategoryChart data={stats?.byCategory || []} />
          <TimelineChart data={stats?.timeline || []} />
        </div>

        <div className="h-[420px]">
          <LiveFeed logs={logs} />
        </div>
      </main>
    </div>
  );
}
