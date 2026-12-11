import { useState } from 'react';
import Sidebar from '../components/Sidebar';
import http from '../api/http';

const PRESETS = [
  {
    label: 'Benign (O\'Brien)',
    method: 'GET',
    ip_address: '203.0.113.11',
    path: "/search?q=O'Brien",
    body: '',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'SQLi (/api/ 1=1)',
    method: 'GET',
    ip_address: '198.51.100.20',
    path: '/api/ 1=1',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: "SQLi ('1'='1')",
    method: 'POST',
    ip_address: '198.51.100.21',
    path: "/api/users?id=1' '1'='1",
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'XSS (Body <script>)',
    method: 'POST',
    ip_address: '192.0.2.44',
    path: '/comments',
    body: 'comment=<script>alert(1)</script>',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'XSS (<svg onload>)',
    method: 'GET',
    ip_address: '192.0.2.45',
    path: '/avatar?img=<svg onload=alert(1)>',
    body: '',
    user_agent: 'Mozilla/5.0',
  },
  {
    label: 'Traversal (..;/)',
    method: 'GET',
    ip_address: '203.0.113.50',
    path: '/static/..;/..;/config.yml',
    body: '',
    user_agent: 'python-requests/2.31',
  },
  {
    label: 'OS Cmd (; cat /etc/passwd)',
    method: 'GET',
    ip_address: '198.51.100.30',
    path: '/ping?host=127.0.0.1;cat /etc/passwd',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'SSRF (169.254.169.254)',
    method: 'GET',
    ip_address: '198.51.100.31',
    path: '/fetch?url=http://169.254.169.254/latest/meta-data/',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'SSTI (${7*7})',
    method: 'GET',
    ip_address: '198.51.100.32',
    path: '/render?tpl=${7*7}',
    body: '',
    user_agent: 'curl/8.4',
  },
  {
    label: 'CRLF (%0d%0aSet-Cookie)',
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
  other: 'Other',
  none: 'Normal',
};

export default function Inspect() {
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
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  async function handleInspect(e) {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      const { data } = await http.post('/api/waf/inspect', form);
      setResult(data);
    } catch (err) {
      setError(err.response?.data?.error || 'Could not inspect request.');
    } finally {
      setSubmitting(false);
    }
  }

  function applyPreset(preset) {
    setForm((prev) => ({
      ...prev,
      method: preset.method,
      ip_address: preset.ip_address,
      path: preset.path,
      body: preset.body,
      user_agent: preset.user_agent,
    }));
    setResult(null);
  }

  return (
    <div className="flex min-h-screen bg-base">
      <Sidebar />
      <main className="flex-1 p-6 space-y-5 max-w-[1000px]">
        <div>
          <h1 className="text-lg font-semibold">Inspect HTTP Request</h1>
          <p className="text-sm text-muted">
            Test any request against the 32 OWASP CRS rules and brute-force engine. Every decision is logged to your database.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => applyPreset(preset)}
              className="text-xs font-mono px-2.5 py-1.5 rounded border border-border bg-surface hover:bg-surface2 text-muted hover:text-ink transition-colors"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleInspect} className="bg-surface border border-border rounded-lg p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1">HTTP Method</label>
              <select
                value={form.method}
                onChange={(e) => setForm({ ...form, method: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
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
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Login Status (optional)</label>
              <select
                value={form.login_status}
                onChange={(e) => setForm({ ...form, login_status: Number(e.target.value) })}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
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
              className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
              placeholder="/api/users?id=1' OR '1'='1"
            />
          </div>

          <div>
            <label className="block text-xs font-mono text-muted mb-1">Request Body (optional)</label>
            <textarea
              rows={2}
              value={form.body}
              onChange={(e) => setForm({ ...form, body: e.target.value })}
              className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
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
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Referer (optional)</label>
              <input
                type="text"
                value={form.referer}
                onChange={(e) => setForm({ ...form, referer: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1">Cookie (optional)</label>
              <input
                type="text"
                value={form.cookie}
                onChange={(e) => setForm({ ...form, cookie: e.target.value })}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm font-mono text-ink"
              />
            </div>
          </div>

          {error && (
            <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-md px-3 py-2">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="bg-brand hover:bg-brand/90 disabled:opacity-60 text-base font-medium rounded-md px-5 py-2 text-sm transition-colors"
          >
            {submitting ? 'Inspecting…' : 'Inspect Request'}
          </button>
        </form>

        {result && (
          <div
            className={`border rounded-lg p-5 ${
              result.blocked ? 'bg-danger/10 border-danger/40' : 'bg-safe/10 border-safe/40'
            }`}
          >
            <div className="flex items-center justify-between mb-3">
              <span className={`font-mono text-sm font-semibold ${result.blocked ? 'text-danger' : 'text-safe'}`}>
                {result.blocked ? `BLOCKED (HTTP ${result.httpStatus})` : `ALLOWED (HTTP ${result.httpStatus})`}
              </span>
              <span className="font-mono text-xs text-muted">
                Risk Score: <strong className="text-ink">{result.riskScore}</strong>
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-sm">
              <div>
                <span className="text-muted">Category: </span>
                <span className="font-mono">{CATEGORY_LABEL[result.category] || result.category}</span>
              </div>
              <div>
                <span className="text-muted">Reason: </span>
                <span className="font-mono">{result.reason}</span>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
