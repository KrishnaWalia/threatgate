import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const { login, register, launchTryMode, error, setError } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('admin@threatgate.dev');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [tryBusy, setTryBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    const ok = mode === 'login' ? await login(email, password) : await register(email, password);
    setSubmitting(false);
    if (ok) navigate('/dashboard');
  }

  async function handleTryMode() {
    setTryBusy(true);
    const ok = await launchTryMode();
    setTryBusy(false);
    if (ok) navigate('/dashboard');
  }

  function fillDemo(demoEmail, demoPass) {
    setError('');
    setMode('login');
    setEmail(demoEmail);
    setPassword(demoPass);
  }

  function switchMode(next) {
    setError('');
    setMode(next);
    if (next === 'register') {
      setEmail('');
      setPassword('');
    } else {
      setEmail('admin@threatgate.dev');
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-base bg-cyber-grid px-4">
      <div className="w-full max-w-md">
        <div className="flex items-center gap-2.5 mb-7 justify-center">
          <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_12px_#06B6D4]" />
          <span className="font-mono text-sm font-semibold tracking-wide bg-gradient-to-r from-brand to-accent bg-clip-text text-transparent">
            threatgate / console
          </span>
        </div>

        <div className="bg-surface/95 backdrop-blur border border-border rounded-2xl p-8 shadow-glow">
          <h1 className="text-xl font-semibold mb-1">
            {mode === 'login' ? 'Sign in' : 'Create viewer account'}
          </h1>
          <p className="text-sm text-muted mb-5">
            {mode === 'login'
              ? 'Access the live OWASP CRS firewall console.'
              : 'Public registration creates a read-only viewer account.'}
          </p>

          {mode === 'login' && (
            <div className="flex items-center gap-2 mb-5">
              <button
                type="button"
                onClick={() => fillDemo('admin@threatgate.dev', 'Admin123!')}
                className="flex-1 text-xs font-mono py-1.5 px-2.5 rounded-lg bg-brand/10 hover:bg-brand/20 text-brand border border-brand/25 transition-colors"
              >
                Fill Admin Demo
              </button>
              <button
                type="button"
                onClick={() => fillDemo('viewer@threatgate.dev', 'Viewer123!')}
                className="flex-1 text-xs font-mono py-1.5 px-2.5 rounded-lg bg-surface2 hover:bg-border/60 text-muted hover:text-ink border border-border transition-colors"
              >
                Fill Viewer Demo
              </button>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1.5" htmlFor="email">
                Email
              </label>
              <input
                id="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-brand"
                placeholder="you@org.com"
              />
            </div>
            <div>
              <label className="block text-xs font-mono text-muted mb-1.5" htmlFor="password">
                Password {mode === 'register' && <span className="text-xs">(min 8 chars)</span>}
              </label>
              <input
                id="password"
                type="password"
                required
                minLength={mode === 'register' ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-brand"
                placeholder="••••••••"
              />
            </div>

            {error && (
              <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-lg px-3 py-2">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || tryBusy}
              className="w-full bg-gradient-to-r from-brand to-accent hover:opacity-90 disabled:opacity-60 text-base font-semibold rounded-lg py-2.5 text-sm transition-all shadow-glow"
            >
              {submitting ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Register viewer'}
            </button>
          </form>

          <div className="mt-5 pt-4 border-t border-border space-y-2.5">
            <button
              type="button"
              disabled={submitting || tryBusy}
              onClick={handleTryMode}
              className="w-full bg-safe/15 hover:bg-safe/25 border border-safe/35 text-safe font-medium rounded-lg py-2 text-sm transition-colors disabled:opacity-60"
            >
              {tryBusy ? 'Generating 500 demo requests…' : '⚡ Try Mode (500-Request Demo)'}
            </button>

            <button
              type="button"
              onClick={() => switchMode(mode === 'login' ? 'register' : 'login')}
              className="w-full text-xs text-muted hover:text-ink transition-colors py-1"
            >
              {mode === 'login' ? 'Need an account? Register as viewer' : 'Already have an account? Sign in'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
