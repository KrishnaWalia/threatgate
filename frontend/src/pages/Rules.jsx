import { useEffect, useState, useCallback, useMemo } from 'react';
import Sidebar from '../components/Sidebar';
import Tabs from '../components/ui/Tabs';
import Modal from '../components/ui/Modal';
import { LoadingSkeleton, ErrorRetryBanner } from '../components/ui/LoadingState';
import { useDebounce } from '../hooks/useDebounce';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';
import http from '../api/http';

const CATEGORY_LABEL = { sqli: 'SQL Injection', xss: 'XSS', path_traversal: 'Path Traversal', other: 'Other' };
const CATEGORY_STYLE = {
  sqli: 'bg-danger/15 text-danger border border-danger/30',
  xss: 'bg-warn/15 text-warn border border-warn/30',
  path_traversal: 'bg-accent/15 text-accent border border-accent/30',
  other: 'bg-brand/15 text-brand border border-brand/30',
};

export default function Rules() {
  const { isAdmin } = useAuth();
  const { addToast } = useToast();

  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState(null);

  const [search, setSearch] = useState('');
  const debouncedSearch = useDebounce(search, 250);
  const [catFilter, setCatFilter] = useState('all');
  const [sortBy, setSortBy] = useState('id_asc');

  const [createOpen, setCreateOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [newRule, setNewRule] = useState({ category: 'other', pattern: '', weight: '75', description: '' });
  const [testSample, setTestSample] = useState('');
  const [formErr, setFormErr] = useState('');
  const [adding, setAdding] = useState(false);

  const regexTestResult = useMemo(() => {
    const pattern = newRule.pattern.trim();
    if (!pattern) {
      return { state: 'idle', message: 'Enter a regex pattern above to test.' };
    }
    try {
      const compiled = new RegExp(pattern, 'i');
      if (!testSample) {
        return { state: 'idle', message: 'Valid regex — type a sample payload below to test.' };
      }
      return compiled.test(testSample)
        ? { state: 'match', message: 'MATCHES — WOULD TRIGGER RULE' }
        : { state: 'nomatch', message: 'NO MATCH' };
    } catch {
      return { state: 'invalid', message: 'INVALID REGEX' };
    }
  }, [newRule.pattern, testSample]);

  const load = useCallback(async (attempt = 0) => {
    setLoading(true);
    try {
      const { data } = await http.get('/api/dashboard/rules');
      setRules(Array.isArray(data?.rules) ? data.rules : []);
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
            : 'Could not load rules. Backend may be waking up — click Retry.')
      );
    } finally {
      setLoading(false);
    }
    return undefined;
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const categoryTabs = useMemo(
    () => [
      { id: 'all', label: 'All', count: rules.length },
      { id: 'sqli', label: 'SQLi', count: rules.filter((r) => r.category === 'sqli').length },
      { id: 'xss', label: 'XSS', count: rules.filter((r) => r.category === 'xss').length },
      { id: 'path_traversal', label: 'Traversal', count: rules.filter((r) => r.category === 'path_traversal').length },
      { id: 'other', label: 'Other', count: rules.filter((r) => r.category === 'other').length },
    ],
    [rules]
  );

  const filtered = useMemo(() => {
    const q = debouncedSearch.trim().toLowerCase();
    const list = rules.filter((r) => {
      if (catFilter !== 'all' && r.category !== catFilter) return false;
      if (!q) return true;
      return (
        (r.description || '').toLowerCase().includes(q) ||
        (r.pattern || '').toLowerCase().includes(q) ||
        String(r.id).includes(q)
      );
    });
    return [...list].sort((a, b) => {
      if (sortBy === 'weight_desc') return b.weight - a.weight;
      if (sortBy === 'weight_asc') return a.weight - b.weight;
      if (sortBy === 'active_first') return Number(b.is_active) - Number(a.is_active);
      return a.id - b.id;
    });
  }, [rules, debouncedSearch, catFilter, sortBy]);

  const activeCount = useMemo(() => rules.filter((r) => r.is_active).length, [rules]);

  async function patch(id, body) {
    setBusyId(id);
    try {
      const { data } = await http.patch(`/api/dashboard/rules/${id}`, body);
      setRules((prev) => prev.map((r) => (r.id === id ? data.rule : r)));
      addToast(`Updated rule #${id}`, 'success');
    } catch (err) {
      const msg = err.response?.data?.error || 'Could not update rule.';
      setError(msg);
      addToast(msg, 'error');
    } finally {
      setBusyId(null);
    }
  }

  async function handleAddRule(e) {
    e.preventDefault();
    setFormErr('');
    if (!newRule.pattern.trim() || !newRule.description.trim()) {
      setFormErr('Regex pattern and description are required.');
      return;
    }
    try {
      new RegExp(newRule.pattern);
    } catch {
      setFormErr('Invalid regular expression syntax.');
      return;
    }
    setAdding(true);
    try {
      const { data } = await http.post('/api/dashboard/rules', {
        category: newRule.category,
        pattern: newRule.pattern,
        weight: parseInt(newRule.weight, 10) || 50,
        description: newRule.description,
      });
      setRules((prev) => [...prev, data.rule]);
      setNewRule({ category: 'other', pattern: '', weight: '75', description: '' });
      setTestSample('');
      setCreateOpen(false);
      addToast(`Created custom rule #${data.rule.id}`, 'success');
    } catch (err) {
      setFormErr(err.response?.data?.error || 'Could not add rule.');
    } finally {
      setAdding(false);
    }
  }

  async function confirmDeleteRule() {
    if (!deleteTarget) return;
    const id = deleteTarget.id;
    setBusyId(id);
    try {
      await http.delete(`/api/dashboard/rules/${id}`);
      setRules((prev) => prev.filter((r) => r.id !== id));
      addToast(`Deleted rule #${id}`, 'warning');
      setDeleteTarget(null);
    } catch (err) {
      addToast(err.response?.data?.error || 'Could not delete rule.', 'error');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />
      <main className="flex-1 p-6 space-y-5 max-w-[1220px]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-mono font-bold tracking-tight">OWASP CRS Detection Rules</h1>
            <p className="text-sm text-muted">
              {activeCount} of {rules.length} rules active. Block threshold: 50.
              {isAdmin ? ' Live-tunable CRUD rules.' : ' Read-only for viewers.'}
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="bg-brand hover:bg-brand/90 text-[#030806] font-mono font-bold rounded-lg px-4 py-2 text-xs transition-all shadow-glow"
            >
              + New Custom Rule
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <Tabs tabs={categoryTabs} activeTab={catFilter} onChange={setCatFilter} ariaLabel="Rule categories" />
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search CRS ID, regex…"
              className="bg-surface border border-border rounded-lg px-3 py-1.5 text-xs font-mono text-ink placeholder:text-muted focus:outline-none focus:ring-1 focus:ring-brand w-52"
            />
            <select
              aria-label="Sort rules"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="bg-surface border border-border rounded-lg px-2.5 py-1.5 text-xs font-mono text-ink"
            >
              <option value="id_asc">Sort: ID ↑</option>
              <option value="weight_desc">Sort: Weight High→Low</option>
              <option value="weight_asc">Sort: Weight Low→High</option>
              <option value="active_first">Sort: Active First</option>
            </select>
          </div>
        </div>

        <ErrorRetryBanner message={error} onRetry={() => load(0)} />

        {loading ? (
          <LoadingSkeleton rows={6} label="Loading OWASP CRS signature database…" />
        ) : (
          <div className="bg-surface/90 border border-border rounded-xl overflow-hidden">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-muted uppercase tracking-wide font-mono border-b border-border bg-surface2/40">
                  <th className="px-4 py-3 w-12">ID</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">What it catches</th>
                  <th className="px-4 py-3">Pattern</th>
                  <th className="px-4 py-3 w-20">Weight</th>
                  <th className="px-4 py-3 w-24">Active</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {filtered.map((r) => (
                  <tr key={r.id} className={`transition-colors hover:bg-surface2/40 ${r.is_active ? '' : 'opacity-45'}`}>
                    <td className="px-4 py-3 font-mono text-muted">{r.id}</td>
                    <td className="px-4 py-3">
                      <span className={`text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded ${CATEGORY_STYLE[r.category]}`}>
                        {CATEGORY_LABEL[r.category] || r.category}
                      </span>
                    </td>
                    <td className="px-4 py-3">{r.description}</td>
                    <td className="px-4 py-3 font-mono text-xs text-muted max-w-[260px] truncate" title={r.pattern}>{r.pattern}</td>
                    <td className="px-4 py-3">
                      {isAdmin ? (
                        <input
                          aria-label={`Weight for rule ${r.id}`}
                          type="number"
                          min="1"
                          max="100"
                          defaultValue={r.weight}
                          key={`${r.id}-${r.weight}`}
                          onBlur={(e) => {
                            const w = parseInt(e.target.value, 10);
                            if (w >= 1 && w <= 100 && w !== r.weight) patch(r.id, { weight: w });
                          }}
                          className="w-16 bg-base border border-border rounded-md px-2 py-1 font-mono text-xs"
                        />
                      ) : (
                        <span className="font-mono">{r.weight}</span>
                      )}
                    </td>
                    <td className="px-4 py-3 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!isAdmin || busyId === r.id}
                        onClick={() => patch(r.id, { is_active: !r.is_active })}
                        className={`text-xs font-mono px-2.5 py-1 rounded-md border transition-colors ${
                          r.is_active ? 'border-brand/40 text-brand bg-brand/10' : 'border-border text-muted'
                        } disabled:cursor-not-allowed`}
                      >
                        {r.is_active ? 'on' : 'off'}
                      </button>
                      {isAdmin && r.id > 32 && (
                        <button
                          type="button"
                          disabled={busyId === r.id}
                          onClick={() => setDeleteTarget(r)}
                          className="text-xs font-mono text-danger hover:underline"
                        >
                          del
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <Modal
          open={createOpen}
          title="+ Create Custom Detection Rule"
          onClose={() => {
            setCreateOpen(false);
            setTestSample('');
          }}
        >
          <form onSubmit={handleAddRule} className="space-y-3 font-mono text-xs">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-muted mb-1">Category</label>
                <select
                  value={newRule.category}
                  onChange={(e) => setNewRule({ ...newRule, category: e.target.value })}
                  className="w-full bg-surface2 border border-border rounded-lg px-2.5 py-2 text-ink"
                >
                  <option value="sqli">sqli</option>
                  <option value="xss">xss</option>
                  <option value="path_traversal">path_traversal</option>
                  <option value="other">other</option>
                </select>
              </div>
              <div>
                <label className="block text-muted mb-1">Weight (1–100)</label>
                <input
                  type="number"
                  min="1"
                  max="100"
                  value={newRule.weight}
                  onChange={(e) => setNewRule({ ...newRule, weight: e.target.value })}
                  className="w-full bg-surface2 border border-border rounded-lg px-2.5 py-2 text-ink"
                />
              </div>
            </div>
            <div>
              <label className="block text-muted mb-1">Regex Pattern</label>
              <input
                type="text"
                value={newRule.pattern}
                onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
                placeholder="\bforbidden_token\b"
                className="w-full bg-surface2 border border-border rounded-lg px-2.5 py-2 text-ink"
              />
            </div>
            <div>
              <label className="block text-muted mb-1">Description</label>
              <input
                type="text"
                value={newRule.description}
                onChange={(e) => setNewRule({ ...newRule, description: e.target.value })}
                placeholder="Custom secret token block"
                className="w-full bg-surface2 border border-border rounded-lg px-2.5 py-2 text-ink"
              />
            </div>
            <div className="rounded-lg border border-border bg-base/70 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="regex-sandbox-input" className="text-muted">
                  Test Sample Payload (Live Regex Sandbox)
                </label>
                <span
                  data-testid="regex-sandbox-status"
                  className={`text-[10px] px-2 py-0.5 rounded border ${
                    regexTestResult.state === 'match'
                      ? 'bg-brand/15 text-brand border-brand/40'
                      : regexTestResult.state === 'invalid'
                        ? 'bg-danger/15 text-danger border-danger/40'
                        : regexTestResult.state === 'nomatch'
                          ? 'bg-warn/15 text-warn border-warn/40'
                          : 'bg-surface2 text-muted border-border'
                  }`}
                >
                  {regexTestResult.message}
                </span>
              </div>
              <input
                id="regex-sandbox-input"
                type="text"
                value={testSample}
                onChange={(e) => setTestSample(e.target.value)}
                placeholder="e.g. /api/users?token=forbidden_token"
                className="w-full bg-surface2 border border-border rounded-lg px-2.5 py-2 text-ink"
              />
            </div>
            {formErr && <p className="text-danger">{formErr}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => {
                  setCreateOpen(false);
                  setTestSample('');
                }}
                className="px-3 py-1.5 rounded-lg border border-border text-muted"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={adding}
                className="bg-brand text-[#030806] font-bold px-4 py-1.5 rounded-lg"
              >
                {adding ? 'Saving…' : 'Save Rule'}
              </button>
            </div>
          </form>
        </Modal>

        <Modal
          open={Boolean(deleteTarget)}
          title="Confirm Rule Deletion"
          onClose={() => setDeleteTarget(null)}
          footer={
            <>
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 rounded-lg border border-border text-xs font-mono text-muted"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmDeleteRule}
                className="px-4 py-1.5 rounded-lg bg-danger text-ink text-xs font-mono font-bold"
              >
                Delete Rule
              </button>
            </>
          }
        >
          <p className="text-muted font-mono text-xs">
            Are you sure you want to permanently delete rule <strong className="text-ink">#{deleteTarget?.id}</strong> ({deleteTarget?.description})?
          </p>
        </Modal>
      </main>
    </div>
  );
}
