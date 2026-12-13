import { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';

const AUTO_COMMANDS = [
  './start-backend.sh --mode=mysql --crs=32 --watch',
  'threatgatectl inspect --stream --threshold=50',
  'threatgatectl blocked-ips --list --sliding-window',
  'tail -f /var/log/threatgate/owasp-crs.log',
];

const STREAM_POOL = [
  { ip: '198.51.100.21', method: 'POST', path: "/api/users?id=1' '1'='1", crs: 'CRS-942100', cat: 'SQLi', score: 75, action: 'blocked', banReason: 'CRS-942100 Quoted SQLi Tautology' },
  { ip: '203.0.113.11', method: 'GET', path: "/search?q=O'Brien", crs: 'PASS', cat: 'Normal', score: 0, action: 'allowed' },
  { ip: '192.0.2.44', method: 'POST', path: '/comments [body: <script>alert(1)</script>]', crs: 'CRS-941100', cat: 'XSS', score: 100, action: 'blocked', banReason: 'CRS-941100 Script Tag XSS' },
  { ip: '185.220.101.14', method: 'GET', path: '/ping?host=127.0.0.1;cat /etc/passwd', crs: 'CRS-932100', cat: 'RCE', score: 100, action: 'blocked', banReason: 'CRS-932100 Unix Command Injection' },
  { ip: '203.0.113.19', method: 'GET', path: '/api/products?page=2&sort=price', crs: 'PASS', cat: 'Normal', score: 0, action: 'allowed' },
  { ip: '198.51.100.77', method: 'POST', path: '/login [401 Failed x5 Brute-Force]', crs: 'BF-LOGIN', cat: 'BruteForce', score: 90, action: 'blocked', banReason: 'Brute force: 5 failed logins / 60s' },
  { ip: '192.0.2.99', method: 'GET', path: '/static/..;/..;/etc/passwd', crs: 'CRS-930100', cat: 'LFI', score: 100, action: 'blocked', banReason: 'CRS-930100 Matrix Path Traversal' },
  { ip: '198.51.100.31', method: 'GET', path: '/fetch?url=http://169.254.169.254/latest/meta-data/', crs: 'CRS-934100', cat: 'SSRF', score: 80, action: 'blocked', banReason: 'CRS-934100 Cloud Metadata SSRF' },
  { ip: '203.0.113.42', method: 'GET', path: '/health?check=ok', crs: 'PASS', cat: 'Normal', score: 0, action: 'allowed' },
  { ip: '198.51.100.32', method: 'GET', path: '/render?tpl=${7*7}', crs: 'CRS-933100', cat: 'SSTI', score: 80, action: 'blocked', banReason: 'CRS-933100 Server Template Injection' },
  { ip: '198.51.100.33', method: 'GET', path: '/redirect?url=/home%0d%0aSet-Cookie:admin=1', crs: 'CRS-921110', cat: 'CRLF', score: 80, action: 'blocked', banReason: 'CRS-921110 CRLF Header Splitting' },
];

const INITIAL_BLOCKS = [
  { ip: '198.51.100.77', reason: 'Brute force: 5 failed logins in 60s', ttl: '04:42' },
  { ip: '185.220.101.14', reason: 'CRS-932100 Unix RCE (;cat /etc/passwd)', ttl: '04:58' },
  { ip: '192.0.2.88', reason: 'Repeated attacks (8 SQLi strikes / 60s)', ttl: '03:19' },
];

function nowTime() {
  return new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function quickEvaluateInput(raw) {
  const lower = raw.toLowerCase();
  if (/1\s*=\s*1|'1'\s*=\s*'1'|union\s+select|--|sleep\(|drop\s+table/.test(lower)) {
    return { crs: 'CRS-942100', cat: 'SQLi', score: 85, action: 'blocked', banReason: 'CRS-942100 Manual SQLi Probe' };
  }
  if (/<script|onerror=|onload=|javascript:|<svg/.test(lower)) {
    return { crs: 'CRS-941100', cat: 'XSS', score: 90, action: 'blocked', banReason: 'CRS-941100 Manual XSS Probe' };
  }
  if (/\.\.\/|\.\.;\/|\/etc\/passwd|\.env/.test(lower)) {
    return { crs: 'CRS-930100', cat: 'LFI', score: 85, action: 'blocked', banReason: 'CRS-930100 Path Traversal Probe' };
  }
  if (/;\s*(cat|ls|whoami|id|env)|\$\(|cmd\.exe|powershell/.test(lower)) {
    return { crs: 'CRS-932100', cat: 'RCE', score: 95, action: 'blocked', banReason: 'CRS-932100 OS Command Injection' };
  }
  if (/\$\{.*\}|\{\{.*\}\}|169\.254\.169\.254|%0d%0a/.test(lower)) {
    return { crs: 'CRS-933100', cat: 'SSTI/SSRF', score: 80, action: 'blocked', banReason: 'CRS-933100 Advanced Payload' };
  }
  return { crs: 'PASS', cat: 'Normal', score: 0, action: 'allowed' };
}

function Feature({ tag, title, desc }) {
  return (
    <div className="bg-surface/90 backdrop-blur border border-border hover:border-brand/50 rounded-xl p-5 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-glow">
      <span className="inline-block text-[10px] font-mono uppercase tracking-wider text-brand bg-brand/10 border border-brand/30 rounded px-2 py-0.5 mb-3">
        {tag}
      </span>
      <h3 className="text-sm font-semibold font-mono mb-1.5 text-ink">{title}</h3>
      <p className="text-sm text-muted leading-relaxed">{desc}</p>
    </div>
  );
}

export default function Landing() {
  const [typedCmd, setTypedCmd] = useState('');
  const [cmdIdx, setCmdIdx] = useState(0);
  const [running, setRunning] = useState(true);
  const [cliInput, setCliInput] = useState('');
  const [blockedIps, setBlockedIps] = useState(INITIAL_BLOCKS);
  const [counters, setCounters] = useState({ total: 1428, blocked: 612, allowed: 816 });
  const [lines, setLines] = useState(() => [
    { id: 1, kind: 'sys', text: '[BOOT] ThreatGate Java WAF Engine v2.0 | JDK 26 | JDBC MySQL/H2 CONNECTED' },
    { id: 2, kind: 'sys', text: '[INIT] Compiled 32 OWASP Core Rule Set (CRS) signatures | Threshold=50' },
    { id: 3, kind: 'req', time: nowTime(), ip: '198.51.100.21', method: 'POST', path: "/api/users?id=1' '1'='1", crs: 'CRS-942100', score: 75, action: 'blocked' },
    { id: 4, kind: 'req', time: nowTime(), ip: '203.0.113.11', method: 'GET', path: "/search?q=O'Brien", crs: 'PASS', score: 0, action: 'allowed' },
    { id: 5, kind: 'req', time: nowTime(), ip: '185.220.101.14', method: 'GET', path: '/ping?host=127.0.0.1;cat /etc/passwd', crs: 'CRS-932100', score: 100, action: 'blocked' },
  ]);
  const nextIdRef = useRef(10);
  const poolIdxRef = useRef(2);
  const terminalRef = useRef(null);

  useEffect(() => {
    const target = AUTO_COMMANDS[cmdIdx % AUTO_COMMANDS.length];
    let charPos = 0;
    setTypedCmd('');
    const typeTimer = setInterval(() => {
      charPos += 1;
      setTypedCmd(target.slice(0, charPos));
      if (charPos >= target.length) {
        clearInterval(typeTimer);
        setTimeout(() => setCmdIdx((c) => c + 1), 2600);
      }
    }, 42);
    return () => clearInterval(typeTimer);
  }, [cmdIdx]);

  useEffect(() => {
    if (!running) return undefined;
    const timer = setInterval(() => {
      const item = STREAM_POOL[poolIdxRef.current % STREAM_POOL.length];
      poolIdxRef.current += 1;
      pushEvent(item);
    }, 1750);
    return () => clearInterval(timer);
  }, [running]);

  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [lines]);

  function pushEvent(item, customCmd) {
    const id = nextIdRef.current++;
    const entry = {
      id,
      kind: 'req',
      time: nowTime(),
      ip: item.ip,
      method: item.method,
      path: item.path,
      crs: item.crs,
      score: item.score,
      action: item.action,
    };
    setLines((prev) => {
      const next = customCmd
        ? [...prev, { id: nextIdRef.current++, kind: 'cmd', text: `root@threatgate:~# ${customCmd}` }, entry]
        : [...prev, entry];
      return next.slice(-18);
    });
    setCounters((prev) => ({
      total: prev.total + 1,
      blocked: prev.blocked + (item.action === 'blocked' ? 1 : 0),
      allowed: prev.allowed + (item.action === 'allowed' ? 1 : 0),
    }));
    if (item.action === 'blocked' && item.banReason) {
      setBlockedIps((prev) => {
        const filtered = prev.filter((b) => b.ip !== item.ip);
        return [{ ip: item.ip, reason: item.banReason, ttl: '05:00' }, ...filtered].slice(0, 5);
      });
    }
  }

  function fireQuickAttack(type) {
    if (type === 'sqli') {
      pushEvent(STREAM_POOL[0], `curl -X POST "http://target/api/users?id=1' '1'='1"`);
    } else if (type === 'xss') {
      pushEvent(STREAM_POOL[2], `curl -X POST http://target/comments -d "comment=<script>alert(1)</script>"`);
    } else if (type === 'rce') {
      pushEvent(STREAM_POOL[3], `curl "http://target/ping?host=127.0.0.1;cat /etc/passwd"`);
    } else if (type === 'bf') {
      pushEvent(STREAM_POOL[5], `hydra -l admin@threatgate.dev -P rockyou.txt target http-post /login`);
    } else {
      pushEvent(STREAM_POOL[1], `curl "http://target/search?q=O'Brien"`);
    }
  }

  function handleCliSubmit(e) {
    e.preventDefault();
    const raw = cliInput.trim();
    if (!raw) return;
    setCliInput('');
    const cmdLine = { id: nextIdRef.current++, kind: 'cmd', text: `root@threatgate:~# ${raw}` };

    if (raw === 'clear') {
      setLines([{ id: nextIdRef.current++, kind: 'sys', text: '[CLEARED] Console buffer reset. Monitoring live traffic...' }]);
      return;
    }
    if (raw === 'help') {
      setLines((prev) => [
        ...prev.slice(-14),
        cmdLine,
        { id: nextIdRef.current++, kind: 'sys', text: 'Commands: status | rules | blocked | clear | or type any path e.g. /api/ 1=1' },
      ]);
      return;
    }
    if (raw === 'status') {
      setLines((prev) => [
        ...prev.slice(-14),
        cmdLine,
        {
          id: nextIdRef.current++,
          kind: 'sys',
          text: `[STATUS] Engine=ACTIVE | CRS=32 rules | Inspected=${counters.total} | Blocked=${counters.blocked} | ActiveBans=${blockedIps.length}`,
        },
      ]);
      return;
    }
    if (raw === 'rules') {
      setLines((prev) => [
        ...prev.slice(-14),
        cmdLine,
        { id: nextIdRef.current++, kind: 'sys', text: '[CRS] 942xxx SQLi (11) | 941xxx XSS (8) | 930/931 LFI/RFI (7) | 932 RCE (2) | 933/934/921/913 (4)' },
      ]);
      return;
    }
    if (raw === 'blocked') {
      setLines((prev) => [
        ...prev.slice(-14),
        cmdLine,
        {
          id: nextIdRef.current++,
          kind: 'sys',
          text: `[BANNED] ${blockedIps.map((b) => b.ip).join(', ') || 'No active bans'}`,
        },
      ]);
      return;
    }

    const path = raw.startsWith('/') ? raw : `/${raw}`;
    const verdict = quickEvaluateInput(path);
    pushEvent(
      {
        ip: '10.13.37.99',
        method: 'GET',
        path,
        crs: verdict.crs,
        cat: verdict.cat,
        score: verdict.score,
        action: verdict.action,
        banReason: verdict.banReason,
      },
      `curl -i "http://threatgate-proxy${path}"`
    );
  }

  function handleUnban(ip) {
    setBlockedIps((prev) => prev.filter((b) => b.ip !== ip));
    setLines((prev) => [
      ...prev.slice(-16),
      { id: nextIdRef.current++, kind: 'sys', text: `[UNBAN] Lifted IP ban for ${ip} & cleared sliding windows.` },
    ]);
  }

  return (
    <div className="min-h-screen bg-base bg-cyber-grid text-ink">
      <header className="max-w-7xl mx-auto px-6 py-5 flex items-center justify-between border-b border-border/60">
        <div className="flex items-center gap-3">
          <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_14px_#00FF66]" />
          <span className="font-mono text-base font-bold tracking-wider text-brand neon-text">
            THREATGATE_WAF
          </span>
          <span className="hidden sm:inline-block text-[10px] font-mono text-muted border border-border rounded px-2 py-0.5 bg-surface">
            v2.0 // OWASP-CRS-32
          </span>
        </div>
        <div className="flex items-center gap-3">
          <Link
            to="/login"
            className="text-xs font-mono border border-brand/40 bg-brand/10 hover:bg-brand/20 text-brand rounded-lg px-3.5 py-2 transition-all"
          >
            $ ssh_console
          </Link>
          <Link
            to="/login"
            className="text-xs font-mono bg-brand hover:bg-brand/90 text-[#030806] font-bold rounded-lg px-4 py-2 transition-all shadow-glow"
          >
            LAUNCH CONSOLE →
          </Link>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 pt-10 pb-20">
        <div className="grid lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-5 pt-2">
            <span className="inline-flex items-center gap-2 text-[11px] font-mono uppercase tracking-widest text-brand bg-brand/10 border border-brand/30 rounded-full px-3 py-1 mb-5">
              <span className="h-2 w-2 rounded-full bg-brand animate-ping" />
              LIVE REVERSE-PROXY FIREWALL
            </span>

            <h1 className="text-3xl sm:text-5xl font-bold leading-tight mb-5 tracking-tight">
              Intercept{' '}
              <span className="text-brand neon-text font-mono">
                [SQLi, XSS, RCE]
              </span>{' '}
              before a single packet hits your app.
            </h1>

            <p className="text-muted text-sm sm:text-base leading-relaxed mb-7">
              A pure Core Java reverse-proxy WAF executing <span className="text-ink font-mono">32 OWASP Core Rule Set</span> signatures,
              6-round payload de-obfuscation, and multithreaded sliding-window IP bans — backed live by MySQL &amp; Embedded H2.
            </p>

            <div className="grid grid-cols-3 gap-3 mb-7 font-mono">
              <div className="bg-surface/90 border border-border rounded-xl p-3">
                <div className="text-[10px] text-muted uppercase">Inspected</div>
                <div className="text-xl font-bold text-ink mt-0.5">{counters.total.toLocaleString()}</div>
              </div>
              <div className="bg-surface/90 border border-danger/30 rounded-xl p-3">
                <div className="text-[10px] text-danger uppercase">Blocked</div>
                <div className="text-xl font-bold text-danger mt-0.5">{counters.blocked.toLocaleString()}</div>
              </div>
              <div className="bg-surface/90 border border-brand/30 rounded-xl p-3">
                <div className="text-[10px] text-brand uppercase">Banned IPs</div>
                <div className="text-xl font-bold text-brand mt-0.5">{blockedIps.length}</div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <Link
                to="/login"
                className="bg-brand hover:bg-brand/90 text-[#030806] font-mono font-bold rounded-lg px-6 py-3 text-sm transition-all shadow-glow"
              >
                &gt;_ ENTER SECURITY CONSOLE
              </Link>
              <button
                type="button"
                onClick={() => fireQuickAttack('sqli')}
                className="border border-danger/45 bg-danger/10 hover:bg-danger/20 text-danger font-mono text-xs rounded-lg px-4 py-3 transition-colors"
              >
                ⚡ Simulate Live Attack
              </button>
            </div>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="bg-[#040B07]/95 backdrop-blur border border-brand/35 rounded-xl overflow-hidden shadow-glow terminal-scanlines">
              <div className="px-4 py-2.5 border-b border-border flex flex-wrap items-center justify-between gap-2 bg-surface2/90">
                <div className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-full bg-danger/80" />
                  <span className="h-3 w-3 rounded-full bg-warn/80" />
                  <span className="h-3 w-3 rounded-full bg-brand/80" />
                  <span className="ml-2 text-xs font-mono text-brand/90 truncate">
                    root@threatgate-waf:~/backend — live-cli
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setRunning((r) => !r)}
                    className={`text-[10px] font-mono px-2.5 py-0.5 rounded border transition-colors ${
                      running
                        ? 'border-brand/40 bg-brand/15 text-brand'
                        : 'border-warn/40 bg-warn/15 text-warn'
                    }`}
                  >
                    {running ? '● STREAMING' : '❚❚ PAUSED'}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setLines([{ id: nextIdRef.current++, kind: 'sys', text: '[CLEARED] Waiting for incoming packets...' }])
                    }
                    className="text-[10px] font-mono px-2 py-0.5 rounded border border-border text-muted hover:text-ink"
                  >
                    CLEAR
                  </button>
                </div>
              </div>

              <div className="px-4 py-2 border-b border-border/70 bg-base/80 font-mono text-xs flex items-center gap-2 text-brand">
                <span className="text-accent shrink-0">root@threatgate:~#</span>
                <span className="truncate neon-text">{typedCmd}</span>
                <span className="inline-block w-2 h-3.5 bg-brand cursor-blink shrink-0" />
              </div>

              <div
                ref={terminalRef}
                className="p-4 h-[250px] overflow-y-auto scroll-thin font-mono text-xs space-y-1.5"
              >
                {lines.map((line) => {
                  if (line.kind === 'sys') {
                    return (
                      <div key={line.id} className="text-brand/85">
                        {line.text}
                      </div>
                    );
                  }
                  if (line.kind === 'cmd') {
                    return (
                      <div key={line.id} className="text-accent font-semibold">
                        {line.text}
                      </div>
                    );
                  }
                  const isBlocked = line.action === 'blocked';
                  return (
                    <div
                      key={line.id}
                      className={`flex flex-wrap items-center gap-x-2 gap-y-1 py-0.5 ${
                        isBlocked ? 'text-danger' : 'text-brand'
                      }`}
                    >
                      <span className="text-muted">[{line.time}]</span>
                      <span className="text-accent">{line.ip}</span>
                      <span className="text-ink/80">{line.method}</span>
                      <span className="text-ink truncate max-w-[230px] sm:max-w-[290px]">{line.path}</span>
                      <span className="text-muted ml-auto">[{line.crs}]</span>
                      <span className="text-warn">risk={line.score}</span>
                      <span
                        className={`px-1.5 py-0.2 rounded text-[10px] font-bold uppercase ${
                          isBlocked
                            ? 'bg-danger/20 text-danger border border-danger/40'
                            : 'bg-brand/15 text-brand border border-brand/35'
                        }`}
                      >
                        {isBlocked ? 'BLOCKED 403' : 'ALLOWED 200'}
                      </span>
                    </div>
                  );
                })}
              </div>

              <div className="px-4 py-2.5 border-t border-border bg-surface/90 flex flex-wrap items-center gap-1.5">
                <span className="text-[10px] font-mono text-muted mr-1">INJECT:</span>
                <button
                  type="button"
                  onClick={() => fireQuickAttack('sqli')}
                  className="text-[11px] font-mono px-2.5 py-1 rounded border border-danger/35 bg-danger/10 hover:bg-danger/20 text-danger transition-colors"
                >
                  SQLi &apos;1&apos;=&apos;1&apos;
                </button>
                <button
                  type="button"
                  onClick={() => fireQuickAttack('xss')}
                  className="text-[11px] font-mono px-2.5 py-1 rounded border border-warn/35 bg-warn/10 hover:bg-warn/20 text-warn transition-colors"
                >
                  XSS &lt;script&gt;
                </button>
                <button
                  type="button"
                  onClick={() => fireQuickAttack('rce')}
                  className="text-[11px] font-mono px-2.5 py-1 rounded border border-danger/35 bg-danger/10 hover:bg-danger/20 text-danger transition-colors"
                >
                  RCE ;cat
                </button>
                <button
                  type="button"
                  onClick={() => fireQuickAttack('bf')}
                  className="text-[11px] font-mono px-2.5 py-1 rounded border border-accent/35 bg-accent/10 hover:bg-accent/20 text-accent transition-colors"
                >
                  BruteForce
                </button>
                <button
                  type="button"
                  onClick={() => fireQuickAttack('clean')}
                  className="text-[11px] font-mono px-2.5 py-1 rounded border border-brand/35 bg-brand/10 hover:bg-brand/20 text-brand transition-colors"
                >
                  Clean 200
                </button>
              </div>

              <form onSubmit={handleCliSubmit} className="px-4 py-2.5 border-t border-border bg-base flex items-center gap-2 font-mono text-xs">
                <span className="text-brand shrink-0">threatgate&gt;</span>
                <input
                  type="text"
                  value={cliInput}
                  onChange={(e) => setCliInput(e.target.value)}
                  placeholder="Type 'status', 'rules', 'blocked', 'help', or test a URL like /api/ 1=1 …"
                  className="w-full bg-transparent text-brand placeholder:text-muted/70 focus:outline-none"
                />
                <button
                  type="submit"
                  className="text-[10px] font-mono px-2.5 py-1 rounded bg-brand/15 hover:bg-brand/25 text-brand border border-brand/35 shrink-0"
                >
                  RUN ↵
                </button>
              </form>
            </div>

            <div className="bg-surface/95 border border-border rounded-xl overflow-hidden">
              <div className="px-4 py-2.5 border-b border-border bg-surface2/60 flex items-center justify-between font-mono text-xs">
                <div className="flex items-center gap-2">
                  <span className="h-2 w-2 rounded-full bg-danger animate-pulse" />
                  <span className="text-ink font-semibold">ACTIVE BLOCKED IPs (LIVE JAIL)</span>
                </div>
                <span className="text-muted text-[11px]">{blockedIps.length} enforced</span>
              </div>
              <div className="divide-y divide-border/60 font-mono text-xs">
                {blockedIps.length === 0 && (
                  <div className="px-4 py-3 text-muted text-center">No active IP bans. Click an attack button above!</div>
                )}
                {blockedIps.map((b) => (
                  <div key={b.ip} className="px-4 py-2 flex flex-wrap items-center justify-between gap-2 hover:bg-surface2/40">
                    <div className="flex items-center gap-3">
                      <span className="text-danger font-semibold">{b.ip}</span>
                      <span className="text-muted truncate max-w-[280px] sm:max-w-[360px]">{b.reason}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="text-[10px] px-2 py-0.5 rounded bg-warn/15 text-warn border border-warn/30">
                        TTL {b.ttl}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleUnban(b.ip)}
                        className="text-[10px] text-brand hover:underline"
                      >
                        [unban]
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="grid sm:grid-cols-3 gap-5 mt-14">
          <Feature
            tag="CRS 32 // REGEX"
            title="OWASP Core Rule Set Engine"
            desc="32 compiled checks across SQLi, XSS, LFI/RFI, Unix/Windows RCE, SSRF, SSTI, and CRLF — live-editable without restart."
          />
          <Feature
            tag="CLI + WEB SOC"
            title="Dual Neon Terminal & Web Console"
            desc="Run the pure-Java interactive CLI or launch the real-time web inspector with 500-request Try Mode and live telemetry."
          />
          <Feature
            tag="MYSQL // H2 JDBC"
            title="Zero-Bypass RBAC & Persistence"
            desc="Salted SHA-256 auth, admin/viewer enforcement, and full request audit trails stored directly in MySQL 8.0 or Embedded H2."
          />
        </div>
      </main>
    </div>
  );
}
