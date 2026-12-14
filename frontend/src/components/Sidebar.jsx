import { NavLink } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { API_BASE_URL } from '../config/env';

const linkBase =
  'flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-mono transition-all duration-150 border border-transparent';

export default function Sidebar() {
  const { user, isAdmin, logout } = useAuth();

  return (
    <aside className="w-60 shrink-0 border-r border-border bg-surface/95 backdrop-blur flex flex-col justify-between h-screen sticky top-0">
      <div>
        <div className="px-4 py-5 flex items-center justify-between border-b border-border">
          <div className="flex items-center gap-2.5">
            <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_12px_#00FF66]" />
            <span className="font-mono text-sm font-bold tracking-wide text-brand neon-text">
              threatgate_
            </span>
          </div>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-brand/15 text-brand border border-brand/35">
            CRS 32
          </span>
        </div>

        <nav className="p-3 space-y-1.5">
          <NavLink
            to="/dashboard"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/15 text-brand border-brand/35 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>&gt; live_feed</span>
            <span className="h-1.5 w-1.5 rounded-full bg-brand animate-pulse" />
          </NavLink>
          <NavLink
            to="/inspect"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/15 text-brand border-brand/35 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>&gt; inspect_req</span>
            <span className="text-[10px] font-mono text-accent">WAF</span>
          </NavLink>
          <NavLink
            to="/rules"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/15 text-brand border-brand/35 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>&gt; crs_rules</span>
          </NavLink>
          {isAdmin && (
            <NavLink
              to="/blocked-ips"
              className={({ isActive }) =>
                `${linkBase} ${
                  isActive
                    ? 'bg-brand/15 text-brand border-brand/35 shadow-glow'
                    : 'text-muted hover:text-ink hover:bg-surface2'
                }`
              }
            >
              <span>&gt; blocked_ips</span>
            </NavLink>
          )}
        </nav>
      </div>

      <div className="p-3 border-t border-border bg-base/50">
        <div className="px-3 py-2 mb-2 rounded-lg bg-surface2/70 border border-border">
          <p className="text-xs font-mono truncate text-ink">{user?.email}</p>
          <div className="flex items-center justify-between mt-1.5">
            <span
              className={`inline-block text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded ${
                isAdmin ? 'bg-brand/15 text-brand border border-brand/35' : 'bg-surface text-muted border border-border'
              }`}
            >
              {user?.role}
            </span>
            <span className="text-[10px] font-mono text-brand/80">
              {API_BASE_URL.includes('localhost') || API_BASE_URL.includes('127.0.0.1') ? 'LOCAL :4000' : 'CLOUD API'}
            </span>
          </div>
        </div>
        <button
          onClick={logout}
          className="w-full text-left px-3 py-2 rounded-lg text-xs font-mono text-muted hover:text-danger hover:bg-danger/10 transition-colors"
        >
          $ exit --sign-out
        </button>
      </div>
    </aside>
  );
}
