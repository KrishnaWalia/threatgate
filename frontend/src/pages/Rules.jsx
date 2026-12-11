import { useEffect, useState, useCallback } from 'react';
import Sidebar from '../components/Sidebar';
import http from '../api/http';
import { useAuth } from '../context/AuthContext';

const CATEGORY_LABEL = { sqli: 'SQL Injection', xss: 'XSS', path_traversal: 'Path Traversal', other: 'Other' };
const CATEGORY_STYLE = {
  sqli: 'bg-danger/15 text-danger',
  xss: 'bg-warn/15 text-warn',
  path_traversal: 'bg-brand/15 text-brand',
  other: 'bg-surface2 text-muted',
};

export default function Rules() {
  const { isAdmin } = useAuth();
  const [rules, setRules] = useState([]);
  const [error, setError] = useState('');
  const [busyId, setBusyId] = useState(null);
  const [newRule, setNewRule] = useState({ category: 'other', pattern: '', weight: '75', description: '' });
  const [adding, setAdding] = useState(false);

  const load = useCallback(async () => {
    try {
      const { data } = await http.get('/api/dashboard/rules');
      setRules(data.rules);
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not load rules.');
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  async function patch(id, body) {
    setBusyId(id);
    try {
      const { data } = await http.patch(`/api/dashboard/rules/${id}`, body);
      setRules((prev) => prev.map((r) => (r.id === id ? data.rule : r)));
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not update rule.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleAddRule(e) {
    e.preventDefault();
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
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not add rule.');
    } finally {
      setAdding(false);
    }
  }

  async function handleDelete(id) {
    setBusyId(id);
    try {
      await http.delete(`/api/dashboard/rules/${id}`);
      setRules((prev) => prev.filter((r) => r.id !== id));
      setError('');
    } catch (err) {
      setError(err.response?.data?.error || 'Could not delete rule.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />
      <main className="flex-1 p-6 space-y-5 max-w-[1150px]">
        <div>
          <h1 className="text-lg font-semibold">Detection rules</h1>
          <p className="text-sm text-muted">
            OWASP CRS regex rules run on every request. A request is blocked when its combined risk score reaches 50.
            {isAdmin ? ' Toggle a rule, change its weight, or add a custom regex — it applies instantly.' : ' Read-only for viewers.'}
          </p>
        </div>

        {isAdmin && (
          <form onSubmit={handleAddRule} className="bg-surface border border-border rounded-lg p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Category</label>
              <select
                value={newRule.category}
                onChange={(e) => setNewRule({ ...newRule, category: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-md px-2.5 py-1.5 text-sm font-mono text-ink"
              >
                <option value="sqli">sqli</option>
                <option value="xss">xss</option>
                <option value="path_traversal">path_traversal</option>
                <option value="other">other</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Regex pattern</label>
              <input
                type="text"
                required
                value={newRule.pattern}
                onChange={(e) => setNewRule({ ...newRule, pattern: e.target.value })}
                placeholder="\bforbidden\b"
                className="w-full bg-surface2 border border-border rounded-md px-2.5 py-1.5 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Description</label>
              <input
                type="text"
                required
                value={newRule.description}
                onChange={(e) => setNewRule({ ...newRule, description: e.target.value })}
                placeholder="Custom probe"
                className="w-full bg-surface2 border border-border rounded-md px-2.5 py-1.5 text-sm text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Weight (1–100)</label>
              <input
                type="number"
                min="1"
                max="100"
                value={newRule.weight}
                onChange={(e) => setNewRule({ ...newRule, weight: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-md px-2.5 py-1.5 text-sm font-mono text-ink"
              />
            </div>
            <button
              type="submit"
              disabled={adding}
              className="bg-brand hover:bg-brand/90 text-base font-medium rounded-md px-4 py-1.5 text-sm transition-colors disabled:opacity-60"
            >
              {adding ? 'Adding…' : 'Add rule'}
            </button>
          </form>
        )}

        {error && (
          <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-md px-3 py-2">{error}</div>
        )}

        <div className="bg-surface border border-border rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-muted uppercase tracking-wide font-mono border-b border-border">
                <th className="px-4 py-3 w-12">ID</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">What it catches</th>
                <th className="px-4 py-3">Pattern</th>
                <th className="px-4 py-3 w-20">Weight</th>
                <th className="px-4 py-3 w-24">Active</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rules.map((r) => (
                <tr key={r.id} className={r.is_active ? '' : 'opacity-50'}>
                  <td className="px-4 py-3 font-mono text-muted">{r.id}</td>
                  <td className="px-4 py-3">
                    <span className={`text-[11px] font-mono uppercase tracking-wide px-1.5 py-0.5 rounded ${CATEGORY_STYLE[r.category]}`}>
                      {CATEGORY_LABEL[r.category] || r.category}
                    </span>
                  </td>
                  <td className="px-4 py-3">{r.description}</td>
                  <td className="px-4 py-3 font-mono text-xs text-muted max-w-[260px] truncate" title={r.pattern}>{r.pattern}</td>
                  <td className="px-4 py-3">
                    {isAdmin ? (
                      <input
                        type="number" min="1" max="100" defaultValue={r.weight} key={`${r.id}-${r.weight}`}
                        onBlur={(e) => {
                          const w = parseInt(e.target.value, 10);
                          if (w >= 1 && w <= 100 && w !== r.weight) patch(r.id, { weight: w });
                        }}
                        className="w-16 bg-base border border-border rounded px-2 py-1 font-mono text-xs"
                      />
                    ) : (
                      <span className="font-mono">{r.weight}</span>
                    )}
                  </td>
                  <td className="px-4 py-3 flex items-center gap-2">
                    <button
                      disabled={!isAdmin || busyId === r.id}
                      onClick={() => patch(r.id, { is_active: !r.is_active })}
                      className={`text-xs font-mono px-2 py-1 rounded border ${
                        r.is_active ? 'border-safe/40 text-safe bg-safe/10' : 'border-border text-muted'
                      } disabled:cursor-not-allowed`}
                    >
                      {r.is_active ? 'on' : 'off'}
                    </button>
                    {isAdmin && r.id > 32 && (
                      <button
                        disabled={busyId === r.id}
                        onClick={() => handleDelete(r.id)}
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
      </main>
    </div>
  );
}
