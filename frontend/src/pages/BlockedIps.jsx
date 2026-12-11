import { useEffect, useState, useCallback } from 'react';
import Sidebar from '../components/Sidebar';
import http from '../api/http';

function formatDate(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString();
}

export default function BlockedIps() {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState('');
  const [removingId, setRemovingId] = useState(null);
  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('');
  const [durationInput, setDurationInput] = useState('5');
  const [blocking, setBlocking] = useState(false);

  const load = useCallback(async () => {
    try {
      const { data } = await http.get('/api/dashboard/blocked-ips');
      setRows(data.blockedIps);
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not load blocked IPs.');
    }
  }, []);

  useEffect(() => {
    load();
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  }, [load]);

  async function handleManualBlock(e) {
    e.preventDefault();
    if (!ipInput.trim()) return;
    setBlocking(true);
    try {
      const { data } = await http.post('/api/dashboard/blocked-ips', {
        ip_address: ipInput.trim(),
        reason: reasonInput.trim() || 'Manual admin block',
        duration_minutes: parseInt(durationInput, 10) || 0,
      });
      setRows((prev) => [data.blockedIp, ...prev.filter((r) => r.ip_address !== data.blockedIp.ip_address)]);
      setIpInput('');
      setReasonInput('');
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not block IP.');
    } finally {
      setBlocking(false);
    }
  }

  async function handleUnblock(id) {
    setRemovingId(id);
    try {
      await http.delete(`/api/dashboard/blocked-ips/${id}`);
      setRows((prev) => prev.filter((r) => r.id !== id));
    } catch (err) {
      setError(err.response?.data?.error || 'Could not remove block.');
    } finally {
      setRemovingId(null);
    }
  }

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />

      <main className="flex-1 p-6 space-y-5 max-w-[1000px]">
        <div>
          <h1 className="text-lg font-semibold">Blocked IPs</h1>
          <p className="text-sm text-muted">
            Admin-only. IPs auto-blocked by the brute-force/rate-limit logic, plus manual blocks.
          </p>
        </div>

        <form onSubmit={handleManualBlock} className="bg-surface border border-border rounded-lg p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs font-mono text-muted mb-1">IP address</label>
            <input
              type="text"
              required
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="203.0.113.50"
              className="w-full bg-surface2 border border-border rounded-md px-3 py-1.5 text-sm font-mono text-ink"
            />
          </div>
          <div>
            <label className="block text-xs font-mono text-muted mb-1">Reason</label>
            <input
              type="text"
              value={reasonInput}
              onChange={(e) => setReasonInput(e.target.value)}
              placeholder="Manual admin block"
              className="w-full bg-surface2 border border-border rounded-md px-3 py-1.5 text-sm text-ink"
            />
          </div>
          <div>
            <label className="block text-xs font-mono text-muted mb-1">Minutes (0 = Permanent)</label>
            <input
              type="number"
              min="0"
              max="525600"
              value={durationInput}
              onChange={(e) => setDurationInput(e.target.value)}
              className="w-full bg-surface2 border border-border rounded-md px-3 py-1.5 text-sm font-mono text-ink"
            />
          </div>
          <button
            type="submit"
            disabled={blocking}
            className="bg-danger/80 hover:bg-danger text-ink font-medium rounded-md px-4 py-1.5 text-sm transition-colors disabled:opacity-60"
          >
            {blocking ? 'Blocking…' : 'Block IP'}
          </button>
        </form>

        {error && (
          <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-md px-3 py-2">
            {error}
          </div>
        )}

        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-muted uppercase tracking-wide font-mono border-b border-border">
                <th className="px-4 py-3">IP address</th>
                <th className="px-4 py-3">Reason</th>
                <th className="px-4 py-3">Blocked at</th>
                <th className="px-4 py-3">Expires</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-muted">
                    No blocked IPs right now.
                  </td>
                </tr>
              )}
              {rows.map((row) => (
                <tr key={row.id}>
                  <td className="px-4 py-3 font-mono">{row.ip_address}</td>
                  <td className="px-4 py-3 text-muted">{row.reason || '—'}</td>
                  <td className="px-4 py-3 text-muted">{formatDate(row.blocked_at)}</td>
                  <td className="px-4 py-3 text-muted">
                    {row.expires_at ? formatDate(row.expires_at) : 'Permanent'}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      onClick={() => handleUnblock(row.id)}
                      disabled={removingId === row.id}
                      className="text-xs font-mono text-brand hover:underline disabled:opacity-50"
                    >
                      {removingId === row.id ? 'removing…' : 'unblock'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </main>
    </div>
  );
}
