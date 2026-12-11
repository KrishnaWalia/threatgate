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
    <div className="min-h-screen flex items-center justify-center bg-base px-4">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-2 mb-8 justify-center">
          <span className="h-2 w-2 rounded-full bg-safe" />
          <span className="font-mono text-sm text-muted tracking-wide">threatgate / console</span>
        </div>

        <div className="bg-surface border border-border rounded-lg p-8">
          <h1 className="text-xl font-semibold mb-1">
            {mode === 'login' ? 'Sign in' : 'Create viewer account'}
          </h1>
          <p className="text-sm text-muted mb-6">
            {mode === 'login'
              ? 'Access the live traffic console for your org.'
              : 'Public registration always creates a read-only viewer account.'}
          </p>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-sm text-muted mb-1.5" htmlFor="email">
                Email
              </label>
              <input
                id="email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-brand"
                placeholder="you@org.com"
              />
            </div>
            <div>
              <label className="block text-sm text-muted mb-1.5" htmlFor="password">
                Password {mode === 'register' && <span className="text-xs">(min 8 chars)</span>}
              </label>
              <input
                id="password"
                type="password"
                required
                minLength={mode === 'register' ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-md px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-brand"
                placeholder="••••••••"
              />
            </div>

            {error && (
              <div className="text-sm text-danger bg-danger/10 border border-danger/30 rounded-md px-3 py-2">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || tryBusy}
              className="w-full bg-brand hover:bg-brand/90 disabled:opacity-60 text-base font-medium rounded-md py-2 text-sm transition-colors"
            >
              {submitting ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Register viewer'}
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-border space-y-2.5">
            <button
              type="button"
              disabled={submitting || tryBusy}
              onClick={handleTryMode}
              className="w-full bg-surface2 hover:bg-border/50 border border-border text-ink font-medium rounded-md py-2 text-sm transition-colors disabled:opacity-60"
            >
              {tryBusy ? 'Generating 500 demo requests…' : 'Try Mode (500-Request Demo)'}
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

        <p className="text-xs text-muted text-center mt-6 font-mono">
          demo: admin@threatgate.dev / Admin123! · viewer@threatgate.dev / Viewer123!
        </p>
      </div>
    </div>
  );
}
