import { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import Sidebar from '../components/Sidebar';
import { useToast } from '../context/ToastContext';
import http from '../api/http';

const PRESETS = [
  {
    label: "Benign (O'Brien)",
    tag: 'clean',
    method: 'GET',
    ip_address: '203.0.113.11',
    path: "/search?q=O'Brien",
    body: '',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'SQLi (/api/ 1=1)',
    tag: 'sqli',
    method: 'GET',
    ip_address: '198.51.100.20',
    path: '/api/ 1=1',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: "SQLi ('1'='1')",
    tag: 'sqli',
    method: 'POST',
    ip_address: '198.51.100.21',
    path: "/api/users?id=1' '1'='1",
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'XSS (Body <script>)',
    tag: 'xss',
    method: 'POST',
    ip_address: '192.0.2.44',
    path: '/comments',
    body: 'comment=<script>alert(1)</script>',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'XSS (<svg onload>)',
    tag: 'xss',
    method: 'GET',
    ip_address: '192.0.2.45',
    path: '/avatar?img=<svg onload=alert(1)>',
    body: '',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'Traversal (..;/)',
    tag: 'lfi',
    method: 'GET',
    ip_address: '203.0.113.50',
    path: '/static/..;/..;/config.yml',
    body: '',
    user_agent: 'python-requests/2.31',
  },
  {
    label: 'OS Cmd (; cat /etc/passwd)',
    tag: 'rce',
    method: 'GET',
    ip_address: '198.51.100.30',
    path: '/ping?host=127.0.0.1;cat /etc/passwd',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'SSRF (169.254.169.254)',
    tag: 'ssrf',
    method: 'GET',
    ip_address: '198.51.100.31',
    path: '/fetch?url=http://169.254.169.254/latest/meta-data/',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'SSTI (${7*7})',
    tag: 'ssti',
    method: 'GET',
    ip_address: '198.51.100.32',
    path: '/render?tpl=${7*7}',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'CRLF (%0d%0aSet-Cookie)',
    tag: 'crlf',
    method: 'GET',
    ip_address: '198.51.100.33',
    path: '/redirect?url=/home%0d%0aSet-Cookie:admin=1',
    body: '',
    user_agent: 'curl/8.4',
  },
];

const CATEGORY_LABEL = {
  sqli: 'SQL Injection',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  brute_force: 'Brute Force',
  other: 'Other (CRS)',
  none: 'Normal',
};

export default function Inspect() {
  const location = useLocation();
  const { addToast } = useToast();
  const [form, setForm] = useState({
    ip_address: '127.0.0.1',
    method: 'GET',
    path: '/search?q=hello',
    body: '',
    user_agent: 'threatgate-web/1.0',
    referer: '',
    cookie: '',
    login_status: 0,
  });
  const [activePreset, setActivePreset] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [error, setError] = useState('');

  async function runInspection(payload) {
    setSubmitting(true);
    setError('');
    try {
      const { data } = await http.post('/api/waf/inspect', payload);
      setResult(data);
      addToast(
        data.blocked
          ? `BLOCKED (${data.httpStatus}) · risk=${data.riskScore}`
          : `ALLOWED (${data.httpStatus}) · risk=${data.riskScore}`,
        data.blocked ? 'error' : 'success'
      );
      setHistory((prev) => [{ payload, data, at: new Date().toLocaleTimeString() }, ...prev].slice(0, 6));
    } catch (err) {
      setError(err.response?.data?.error || 'Could not inspect request.');
    } finally {
      setSubmitting(false);
    }
  }

  useEffect(() => {
    if (location.state && location.state.path) {
      const nextForm = {
        ip_address: location.state.ip_address || '127.0.0.1',
        method: location.state.method || 'GET',
        path: location.state.path,
        body: location.state.body || '',
        user_agent: location.state.user_agent || 'threatgate-web/1.0',
        referer: '',
        cookie: '',
        login_status: 0,
      };
      setForm(nextForm);
      runInspection(nextForm);
    }
  }, [location.state]);

  function handleSubmit(e) {
    e.preventDefault();
    runInspection(form);
  }

  function applyAndRunPreset(preset) {
    const nextForm = {
      ...form,
      method: preset.method,
      ip_address: preset.ip_address,
      path: preset.path,
      body: preset.body,
      user_agent: preset.user_agent,
    };
    setActivePreset(preset.label);
    setForm(nextForm);
    runInspection(nextForm);
  }

  const scorePct = result ? Math.min(100, Math.max(0, result.riskScore)) : 0;

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />
      <main className="flex-1 p-6 space-y-5 max-w-[1060px]">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Interactive WAF Inspector</h1>
          <p className="text-sm text-muted">
            Click any attack preset for an instant live check, or customize any field below. Every check persists to your DB.
          </p>
        </div>

        <div className="bg-surface/80 border border-border rounded-xl p-4">
          <p className="text-[11px] font-mono uppercase tracking-wider text-muted mb-2.5">
            1-Click Presentation Presets (auto-inspects immediately)
          </p>
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => applyAndRunPreset(preset)}
                className={`text-xs font-mono px-3 py-1.5 rounded-lg border transition-all ${
                  activePreset === preset.label
                    ? 'border-brand bg-brand/15 text-brand shadow-glow'
                    : preset.tag === 'clean'
                      ? 'border-safe/30 bg-safe/10 text-safe hover:bg-safe/20'
                      : 'border-border bg-surface2/70 text-muted hover:text-ink hover:border-brand/40'
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleInspectWrapper(handleSubmit)} className="bg-surface/90 backdrop-blur border border-border rounded-xl p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1">HTTP Method</label>
              <select
                value={form.method}
                onChange={(e) => setForm({ ...form, method: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink"
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Client IP</label>
              <input
                type="text"
                required
                value={form.ip_address}
                onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Login Status (optional)</label>
              <select
                value={form.login_status}
                onChange={(e) => setForm({ ...form, login_status: Number(e.target.value) })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink"
              >
                <option value={0}>0 (Ignore)</option>
                <option value={200}>200 (Login OK)</option>
                <option value={401}>401 (Login Failed)</option>
                <option value={403}>403 (Forbidden)</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono text-muted mb-1">Path + Query</label>
            <input
              type="text"
              required
              value={form.path}
              onChange={(e) => setForm({ ...form, path: e.target.value })}
              className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
              placeholder="/api/users?id=1' OR '1'='1"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-muted mb-1">Request Body (optional)</label>
            <textarea
              rows={2}
              value={form.body}
              onChange={(e) => setForm({ ...form, body: e.target.value })}
              className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
              placeholder="comment=<script>alert(1)</script>"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1">User-Agent</label>
              <input
                type="text"
                value={form.user_agent}
                onChange={(e) => setForm({ ...form, user_agent: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Referer (optional)</label>
              <input
                type="text"
                value={form.referer}
                onChange={(e) => setForm({ ...form, referer: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Cookie (optional)</label>
              <input
                type="text"
                value={form.cookie}
                onChange={(e) => setForm({ ...form, cookie: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
          </div>

          {error && (
            <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-lg px-3 py-2">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="bg-brand hover:bg-brand/90 disabled:opacity-60 text-[#030806] font-mono font-bold rounded-lg px-5 py-2 text-sm transition-all shadow-glow"
          >
            {submitting ? 'Inspecting…' : '>_ INSPECT REQUEST'}
          </button>
        </form>

        {result && (
          <div
            className={`border rounded-xl p-5 transition-all ${
              result.blocked
                ? 'bg-danger/10 border-danger/40 shadow-dangerGlow'
                : 'bg-safe/10 border-safe/40'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <span className={`font-mono text-base font-bold ${result.blocked ? 'text-danger' : 'text-safe'}`}>
                {result.blocked ? `BLOCKED · HTTP ${result.httpStatus}` : `ALLOWED · HTTP ${result.httpStatus}`}
              </span>
              <span className="font-mono text-xs text-muted">
                Risk Score: <strong className="text-ink text-sm">{result.riskScore}</strong> / 100 (Threshold: 50)
              </span>
            </div>

            <div className="relative h-2.5 w-full rounded-full bg-base/80 border border-border overflow-hidden mb-3">
              <div
                className={`h-full transition-all duration-300 ${result.blocked ? 'bg-danger' : 'bg-safe'}`}
                style={{ width: `${scorePct}%` }}
              />
              <div className="absolute top-0 bottom-0 left-1/2 w-0.5 bg-warn/80" title="Block threshold (50)" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-sm">
              <div>
                <span className="text-muted">Category: </span>
                <span className="font-mono text-ink">{CATEGORY_LABEL[result.category] || result.category}</span>
              </div>
              <div>
                <span className="text-muted">Reason: </span>
                <span className="font-mono text-ink">{result.reason}</span>
              </div>
            </div>
          </div>
        )}

        {history.length > 0 && (
          <div className="bg-surface/80 border border-border rounded-xl overflow-hidden">
            <div className="px-4 py-2.5 border-b border-border text-xs font-mono text-muted uppercase tracking-wider">
              Recent Session Checks
            </div>
            <div className="divide-y divide-border/60">
              {history.map((item, i) => (
                <button
                  key={i}
                  type="button"
                  onClick={() => {
                    setForm(item.payload);
                    setResult(item.data);
                  }}
                  className="w-full text-left px-4 py-2 flex items-center gap-3 text-xs font-mono hover:bg-surface2/50 transition-colors"
                >
                  <span className="text-muted w-16 shrink-0">{item.at}</span>
                  <span className="text-brand w-12 shrink-0">{item.payload.method}</span>
                  <span className="truncate flex-1 text-ink">{item.payload.path}</span>
                  <span className="text-muted w-10 text-right">{item.data.riskScore}</span>
                  <span className={item.data.blocked ? 'text-danger' : 'text-safe'}>
                    {item.data.blocked ? 'BLOCKED' : 'ALLOWED'}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

function handleInspectWrapper(fn) {
  return fn;
}
