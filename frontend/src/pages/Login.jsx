import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import Tabs from '../components/ui/Tabs';
import {
  validateEmail,
  evaluatePasswordStrength,
  validateRegistration,
} from '../utils/validation';

const AUTH_TABS = [
  { id: 'login', label: 'Sign In' },
  { id: 'register', label: 'Register Viewer' },
];

export default function Login() {
  const { login, register, launchTryMode, error, setError } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();

  const [mode, setMode] = useState('login');
  const [email, setEmail] = useState('admin@threatgate.dev');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitting, setSubmitting] = useState(false);
  const [tryBusy, setTryBusy] = useState(false);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  function switchMode(next) {
    setError('');
    setFieldErrors({});
    setMode(next);
    if (next === 'register') {
      setEmail('');
      setPassword('');
      setConfirmPassword('');
    } else {
      setEmail('admin@threatgate.dev');
      setPassword('');
    }
  }

  function fillDemo(demoEmail, demoPass) {
    setError('');
    setFieldErrors({});
    setMode('login');
    setEmail(demoEmail);
    setPassword(demoPass);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    if (mode === 'login') {
      const emailErr = validateEmail(email);
      if (emailErr || !password) {
        setFieldErrors({
          email: emailErr,
          password: !password ? 'Password is required.' : '',
        });
        return;
      }
      setFieldErrors({});
      setSubmitting(true);
      const ok = await login(email, password);
      setSubmitting(false);
      if (ok) {
        addToast(`Signed in as ${email}`, 'success');
        navigate('/dashboard');
      }
      return;
    }

    const check = validateRegistration({ email, password, confirmPassword });
    if (!check.valid) {
      setFieldErrors(check.errors);
      return;
    }
    setFieldErrors({});
    setSubmitting(true);
    const ok = await register(email, password);
    setSubmitting(false);
    if (ok) {
      addToast('Viewer account registered and signed in!', 'success');
      navigate('/dashboard');
    }
  }

  async function handleTryMode() {
    setTryBusy(true);
    const ok = await launchTryMode();
    setTryBusy(false);
    if (ok) {
      addToast('Try Mode populated 500 demo requests!', 'success');
      navigate('/dashboard');
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-base bg-cyber-grid px-4 py-8">
      <div className="w-full max-w-md">
        <div className="flex items-center gap-2.5 mb-6 justify-center">
          <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_12px_#00FF66]" />
          <span className="font-mono text-sm font-bold tracking-wide text-brand neon-text">
            threatgate / auth_gate
          </span>
        </div>

        <div className="bg-surface/95 backdrop-blur border border-border rounded-2xl p-7 shadow-glow space-y-5">
          <div className="flex items-center justify-between">
            <h1 className="text-lg font-mono font-bold text-ink">
              {mode === 'login' ? 'Sign in' : 'Register viewer'}
            </h1>
            <Tabs tabs={AUTH_TABS} activeTab={mode} onChange={switchMode} ariaLabel="Authentication mode" />
          </div>

          {mode === 'login' && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => fillDemo('admin@threatgate.dev', 'Admin123!')}
                className="flex-1 text-xs font-mono py-1.5 px-2.5 rounded-lg bg-brand/10 hover:bg-brand/20 text-brand border border-brand/30 transition-colors"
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

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1.5" htmlFor="email">
                Email
              </label>
              <input
                id="email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
                placeholder="analyst@org.com"
              />
              {fieldErrors.email && (
                <p role="alert" className="text-xs font-mono text-danger mt-1">
                  {fieldErrors.email}
                </p>
              )}
            </div>

            <div>
              <label className="block text-xs font-mono text-muted mb-1.5" htmlFor="password">
                Password
              </label>
              <input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
                placeholder="••••••••"
              />
              {fieldErrors.password && (
                <p role="alert" className="text-xs font-mono text-danger mt-1">
                  {fieldErrors.password}
                </p>
              )}

              {mode === 'register' && (
                <div className="mt-2 space-y-1">
                  <div className="grid grid-cols-4 gap-1.5">
                    {[1, 2, 3, 4].map((step) => (
                      <div
                        key={step}
                        className={`h-1.5 rounded-full transition-colors ${
                          strength.score >= step
                            ? strength.score >= 3
                              ? 'bg-brand'
                              : 'bg-warn'
                            : 'bg-surface2'
                        }`}
                      />
                    ))}
                  </div>
                  <p className="text-[11px] font-mono text-muted">
                    Strength: <span className="text-ink">{strength.label}</span> (8+ chars, uppercase, number, symbol)
                  </p>
                </div>
              )}
            </div>

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-mono text-muted mb-1.5" htmlFor="confirmPassword">
                  Confirm Password
                </label>
                <input
                  id="confirmPassword"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full bg-surface2 border border-border rounded-lg px-3 py-2 text-sm font-mono text-ink focus:outline-none focus:ring-1 focus:ring-brand"
                  placeholder="••••••••"
                />
                {fieldErrors.confirmPassword && (
                  <p role="alert" className="text-xs font-mono text-danger mt-1">
                    {fieldErrors.confirmPassword}
                  </p>
                )}
              </div>
            )}

            {error && (
              <div role="alert" className="text-xs font-mono text-danger bg-danger/10 border border-danger/30 rounded-lg px-3 py-2">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || tryBusy}
              className="w-full bg-brand hover:bg-brand/90 disabled:opacity-60 text-[#030806] font-mono font-bold rounded-lg py-2.5 text-sm transition-all shadow-glow"
            >
              {submitting ? 'Please wait…' : mode === 'login' ? '>_ SIGN IN' : '>_ REGISTER VIEWER'}
            </button>
          </form>

          <div className="pt-3 border-t border-border">
            <button
              type="button"
              disabled={submitting || tryBusy}
              onClick={handleTryMode}
              className="w-full bg-brand/15 hover:bg-brand/25 border border-brand/35 text-brand font-mono font-semibold rounded-lg py-2 text-xs transition-colors disabled:opacity-60"
            >
              {tryBusy ? 'Generating 500 demo requests…' : '⚡ Try Mode (500-Request Demo)'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
