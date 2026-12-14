import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function NotFound() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-base bg-cyber-grid flex items-center justify-center p-6 font-mono">
      <div className="w-full max-w-lg bg-surface/95 border border-brand/35 rounded-2xl p-7 space-y-5 shadow-glow">
        <div className="flex items-center justify-between text-xs text-muted border-b border-border pb-3">
          <span className="text-brand neon-text">threatgate@waf:~$ locate route</span>
          <span className="px-2 py-0.5 rounded bg-danger/15 text-danger border border-danger/35">
            HTTP 404 // ROUTE_NOT_FOUND
          </span>
        </div>

        <div className="space-y-2">
          <h1 className="text-3xl font-bold text-brand neon-text">404</h1>
          <p className="text-sm text-ink">
            Target endpoint does not exist in ThreatGate Console.
          </p>
          <p className="text-xs text-muted">
            Verify the route path or jump back to an authorized console module.
          </p>
        </div>

        <div className="flex flex-wrap gap-3 pt-2">
          {user && (
            <Link
              to="/dashboard"
              className="bg-brand hover:bg-brand/90 text-[#030806] font-bold px-4 py-2 rounded-lg text-xs shadow-glow"
            >
              Go to Dashboard
            </Link>
          )}
          <Link
            to="/"
            className="px-4 py-2 rounded-lg border border-border text-xs text-ink hover:border-brand/50 hover:text-brand"
          >
            Return Home
          </Link>
        </div>
      </div>
    </div>
  );
}
