import { useEffect, useState, useCallback, useMemo } from 'react';
import Sidebar from '../components/Sidebar';
import Modal from '../components/ui/Modal';
import IpIntelModal from '../components/ui/IpIntelModal';
import { LoadingSkeleton, ErrorRetryBanner } from '../components/ui/LoadingState';
import { useDebounce } from '../hooks/useDebounce';
import { useToast } from '../context/ToastContext';
import { validateIpAddress } from '../utils/validation';
import { exportRowsToCsv } from '../utils/exportData';
import http from '../api/http';

function formatDate(ts) {
  if (!ts) return '—';
  return new Date(ts).toLocaleString();
}

export default function BlockedIps() {
  const { addToast } = useToast();
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const debouncedSearch = useDebounce(search, 250);
  const [sortBy, setSortBy] = useState('newest');

  const [unblockTarget, setUnblockTarget] = useState(null);
  const [intelIp, setIntelIp] = useState(null);
  const [removingId, setRemovingId] = useState(null);

  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('');
  const [durationInput, setDurationInput] = useState('5');
  const [ipError, setIpError] = useState('');
  const [blocking, setBlocking] = useState(false);

  const load = useCallback(async (attempt = 0) => {
    try {
      const { data } = await http.get('/api/dashboard/blocked-ips');
      setRows(Array.isArray(data?.blockedIps) ? data.blockedIps : []);
      setError('');
    } catch (err) {
      const status = err.response?.status;
      if (attempt < 1 && (!status || status >= 500)) {
        await new Promise((resolve) => setTimeout(resolve, 1200));
        return load(attempt + 1);
      }
      setError(
        err.response?.data?.error ||
          (err.code === 'ECONNABORTED'
            ? 'Request timed out while backend was busy. Click Retry.'
            : 'Could not load blocked IPs. Backend may be waking up — click Retry.')
      );
    } finally {
      setLoading(false);
    }
    return undefined;
  }, []);

  useEffect(() => {
    let cancelled = false;
    let timerId;

    async function poll() {
      await load(0);
      if (!cancelled) {
        timerId = setTimeout(poll, 10000);
      }
    }

    poll();
    return () => {
      cancelled = true;
      clearTimeout(timerId);
    };
  }, [load]);

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const list = !q
      ? rows
      : rows.filter(
          (r) =>
            (r.ip_address || '').toLowerCase().includes(q) ||
            (r.reason || '').toLowerCase().includes(q)
        );
    return [...list].sort((a, b) => {
      if (sortBy === 'ip_asc') return String(a.ip_address).localeCompare(String(b.ip_address));
      if (sortBy === 'permanent_first') return Number(!b.expires_at) - Number(!a.expires_at);
      return Number(b.id) - Number(a.id);
    });
  }, [rows, debouncedSearch, sortBy]);

  async function handleManualBlock(e) {
    e.preventDefault();
    const validationMsg = validateIpAddress(ipInput);
    if (validationMsg) {
      setIpError(validationMsg);
      return;
    }
    setIpError('');
    setBlocking(true);
    try {
      const { data } = await http.post('/api/dashboard/blocked-ips', {
        ip_address: ipInput.trim(),
        reason: reasonInput.trim() || 'Manual admin block',
        duration_minutes: parseInt(durationInput, 10) || 0,
      });
      setRows((prev) => [data.blockedIp, ...prev.filter((r) => r.ip_address !== data.blockedIp.ip_address)]);
      addToast(`Blocked IP ${data.blockedIp.ip_address}`, 'warning');
      setIpInput('');
      setReasonInput('');
    } catch (err) {
      const msg = err.response?.data?.error || 'Could not block IP.';
      setError(msg);
      addToast(msg, 'error');
    } finally {
      setBlocking(false);
    }
  }

  async function confirmUnblock() {
    if (!unblockTarget) return;
    const id = unblockTarget.id;
    setRemovingId(id);
    try {
      await http.delete(`/api/dashboard/blocked-ips/${id}`);
      setRows((prev) => prev.filter((r) => r.id !== id));
      addToast(`Unblocked ${unblockTarget.ip_address} and cleared sliding windows.`, 'success');
      setUnblockTarget(null);
    } catch (err) {
      addToast(err.response?.data?.error || 'Could not remove block.', 'error');
    } finally {
      setRemovingId(null);
    }
  }

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />

      <main className="flex-1 p-6 space-y-5 max-w-[1100px]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-mono font-bold tracking-tight">Blocked IPs</h1>
            <p className="text-sm text-muted">
              Admin-only. {rows.length} active IP ban(s) enforced by sliding-window & manual rules.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP or reason…"
              className="bg-surface border border-border rounded-lg px-3 py-1.5 text-xs font-mono text-ink placeholder:text-muted focus:outline-none focus:ring-1 focus:ring-brand w-48"
            />
            <select
              aria-label="Sort blocked IPs"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="bg-surface border border-border rounded-lg px-2.5 py-1.5 text-xs font-mono text-ink"
            >
              <option value="newest">Sort: Newest</option>
              <option value="permanent_first">Sort: Permanent First</option>
              <option value="ip_asc">Sort: IP A→Z</option>
            </select>
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() => {
                exportRowsToCsv(['id', 'ip_address', 'reason', 'blocked_at', 'expires_at'], filtered, 'threatgate-blocked-ips.csv');
                addToast(`Exported ${filtered.length} blocked IP record(s) to CSV.`, 'success');
              }}
              className="bg-surface border border-border hover:border-brand/50 disabled:opacity-40 rounded-lg px-3 py-1.5 text-xs font-mono text-ink transition-colors"
            >
              Export CSV
            </button>
          </div>
        </div>

        <form onSubmit={handleManualBlock} noValidate className="bg-surface/90 border border-border rounded-xl p-4 space-y-2">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
            <div>
              <label className="block text-xs font-mono text-muted mb-1">IP address</label>
              <input
                type="text"
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder="203.0.113.50"
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-1.5 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Reason</label>
              <input
                type="text"
                value={reasonInput}
                onChange={(e) => setReasonInput(e.target.value)}
                placeholder="Manual admin block"
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-1.5 text-sm text-ink"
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
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-1.5 text-sm font-mono text-ink"
              />
            </div>
            <button
              type="submit"
              disabled={blocking}
              className="bg-danger/85 hover:bg-danger text-ink font-mono font-bold rounded-lg px-4 py-1.5 text-sm transition-colors disabled:opacity-60 shadow-dangerGlow"
            >
              {blocking ? 'Blocking…' : 'Block IP'}
            </button>
          </div>
          {ipError && <p role="alert" className="text-xs font-mono text-danger">{ipError}</p>}
        </form>

        <ErrorRetryBanner message={error} onRetry={() => load(0)} />

        {loading ? (
          <LoadingSkeleton rows={4} label="Loading active IP bans…" />
        ) : (
          <div className="bg-surface/90 border border-border rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-muted uppercase tracking-wide font-mono border-b border-border bg-surface2/40">
                  <th className="px-4 py-3">IP address</th>
                  <th className="px-4 py-3">Reason</th>
                  <th className="px-4 py-3">Blocked at</th>
                  <th className="px-4 py-3">Expires</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-muted font-mono">
                      No blocked IPs right now.
                    </td>
                  </tr>
                )}
                {filtered.map((row) => (
                  <tr key={row.id} className="hover:bg-surface2/40 transition-colors">
                    <td className="px-4 py-3 font-mono text-accent">{row.ip_address}</td>
                    <td className="px-4 py-3 text-muted">{row.reason || '—'}</td>
                    <td className="px-4 py-3 text-muted text-xs font-mono">{formatDate(row.blocked_at)}</td>
                    <td className="px-4 py-3 text-xs font-mono">
                      {row.expires_at ? (
                        <span className="text-warn">{formatDate(row.expires_at)}</span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-danger/15 text-danger border border-danger/30">
                          Permanent
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right space-x-3">
                      <button
                        type="button"
                        onClick={() => setIntelIp(row.ip_address)}
                        className="text-xs font-mono text-accent hover:underline"
                      >
                        🌍 intel
                      </button>
                      <button
                        type="button"
                        onClick={() => setUnblockTarget(row)}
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
        )}

        <Modal
          open={Boolean(unblockTarget)}
          title="Confirm IP Unblock"
          onClose={() => setUnblockTarget(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setUnblockTarget(null)}
                className="px-3 py-1.5 rounded-lg border border-border text-xs font-mono text-muted"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmUnblock}
                className="px-4 py-1.5 rounded-lg bg-brand text-[#030806] text-xs font-mono font-bold"
              >
                Confirm Unblock
              </button>
            </>
          }
        >
          <p className="text-xs font-mono text-muted">
            Lift the active ban on <strong className="text-brand">{unblockTarget?.ip_address}</strong> and reset all three brute-force sliding windows?
          </p>
        </Modal>

        <IpIntelModal ip={intelIp} onClose={() => setIntelIp(null)} />
      </main>
    </div>
  );
}
