import { Link } from 'react-router-dom';

function Feature({ tag, title, desc }) {
  return (
    <div className="bg-surface/90 backdrop-blur border border-border hover:border-brand/40 rounded-xl p-5 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-glow">
      <span className="inline-block text-[10px] font-mono uppercase tracking-wider text-brand bg-brand/10 border border-brand/20 rounded px-2 py-0.5 mb-3">
        {tag}
      </span>
      <h3 className="text-sm font-semibold mb-1.5 text-ink">{title}</h3>
      <p className="text-sm text-muted leading-relaxed">{desc}</p>
    </div>
  );
}

const PREVIEW_ROWS = [
  { method: 'GET', path: "/api/users?id=1' '1'='1", cat: 'SQLi', score: 75, action: 'blocked' },
  { method: 'POST', path: '/comments (body: <script>)', cat: 'XSS', score: 100, action: 'blocked' },
  { method: 'GET', path: '/ping?host=127.0.0.1;cat /etc/passwd', cat: 'RCE / LFI', score: 100, action: 'blocked' },
  { method: 'GET', path: "/search?q=O'Brien", cat: 'Normal', score: 0, action: 'allowed' },
];

export default function Landing() {
  return (
    <div className="min-h-screen bg-base bg-cyber-grid">
      <header className="max-w-6xl mx-auto px-6 py-5 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_12px_#06B6D4]" />
          <span className="font-mono text-sm font-semibold tracking-wide">threatgate</span>
        </div>
        <Link
          to="/login"
          className="text-sm bg-gradient-to-r from-brand to-accent hover:opacity-90 text-base font-semibold rounded-lg px-4 py-2 transition-all shadow-glow"
        >
          Sign in
        </Link>
      </header>

      <main className="max-w-6xl mx-auto px-6 pt-14 pb-24">
        <div className="grid lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7">
            <span className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-brand bg-brand/10 border border-brand/25 rounded-full px-3 py-1 mb-5">
              <span className="h-1.5 w-1.5 rounded-full bg-safe animate-pulse" />
              OWASP CRS Reverse-Proxy WAF
            </span>
            <h1 className="text-4xl sm:text-5xl font-bold leading-tight mb-5 tracking-tight">
              Real-time defense against{' '}
              <span className="bg-gradient-to-r from-brand via-safe to-accent bg-clip-text text-transparent">
                SQLi, XSS, RCE & brute-force
              </span>{' '}
              attacks.
            </h1>
            <p className="text-muted text-base leading-relaxed mb-8 max-w-xl">
              ThreatGate inspects every HTTP request through a 32-rule OWASP Core Rule Set engine,
              sliding-window IP rate limiters, and multi-round normalization — backed by Core Java,
              multithreaded pipelines, and live MySQL/H2 persistence.
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/login"
                className="bg-gradient-to-r from-brand to-accent hover:opacity-90 text-base font-semibold rounded-lg px-6 py-2.5 text-sm transition-all shadow-glow"
              >
                Open Security Console →
              </Link>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="bg-surface/95 backdrop-blur border border-border rounded-xl overflow-hidden shadow-glow">
              <div className="px-4 py-3 border-b border-border flex items-center justify-between bg-surface2/60">
                <span className="text-xs font-mono text-muted">waf-inspector / live-preview</span>
                <span className="text-[10px] font-mono text-safe px-2 py-0.5 rounded bg-safe/15">ACTIVE</span>
              </div>
              <div className="divide-y divide-border">
                {PREVIEW_ROWS.map((row, idx) => (
                  <div key={idx} className="px-4 py-3 flex items-center gap-3 text-xs font-mono">
                    <span className="text-muted w-10 shrink-0">{row.method}</span>
                    <span className="truncate flex-1 text-ink">{row.path}</span>
                    <span className="text-muted w-16 text-right">{row.score}</span>
                    <span
                      className={`px-2 py-0.5 rounded uppercase text-[10px] ${
                        row.action === 'blocked'
                          ? 'bg-danger/15 text-danger border border-danger/30'
                          : 'bg-safe/15 text-safe border border-safe/30'
                      }`}
                    >
                      {row.action}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="grid sm:grid-cols-3 gap-5 mt-16">
          <Feature
            tag="CRS 32"
            title="OWASP Core Rule Set"
            desc="32 compiled checks for SQLi, XSS, path traversal, OS command injection, SSRF, SSTI, and CRLF — tunable live."
          />
          <Feature
            tag="Interactive"
            title="Live Inspector & 500-Req Try Mode"
            desc="Test any payload in one click, filter live traffic logs, inspect matched details, and populate 500 demo requests."
          />
          <Feature
            tag="RBAC + JDBC"
            title="Role-Based Security & MySQL/H2"
            desc="Salted SHA-256 auth with admin vs. viewer roles enforced by the Java HTTP bridge and persisted via JDBC."
          />
        </div>
      </main>
    </div>
  );
}
