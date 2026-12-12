import { NavLink } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

const linkBase =
  'flex items-center justify-between px-3 py-2.5 rounded-lg text-sm transition-all duration-150 border border-transparent';

export default function Sidebar() {
  const { user, isAdmin, logout } = useAuth();

  return (
    <aside className="w-60 shrink-0 border-r border-border bg-surface/95 backdrop-blur flex flex-col justify-between h-screen sticky top-0">
      <div>
        <div className="px-4 py-5 flex items-center justify-between border-b border-border">
          <div className="flex items-center gap-2.5">
            <span className="h-2.5 w-2.5 rounded-full bg-brand shadow-[0_0_10px_#06B6D4]" />
            <span className="font-mono text-sm font-semibold tracking-wide bg-gradient-to-r from-brand to-accent bg-clip-text text-transparent">
              threatgate
            </span>
          </div>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-safe/15 text-safe border border-safe/30">
            CRS 32
          </span>
        </div>

        <nav className="p-3 space-y-1.5">
          <NavLink
            to="/dashboard"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/10 text-ink border-brand/30 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>Live Feed</span>
            <span className="h-1.5 w-1.5 rounded-full bg-safe animate-pulse" />
          </NavLink>
          <NavLink
            to="/inspect"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/10 text-ink border-brand/30 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>Inspect Request</span>
            <span className="text-[10px] font-mono text-brand">WAF</span>
          </NavLink>
          <NavLink
            to="/rules"
            className={({ isActive }) =>
              `${linkBase} ${
                isActive
                  ? 'bg-brand/10 text-ink border-brand/30 shadow-glow'
                  : 'text-muted hover:text-ink hover:bg-surface2'
              }`
            }
          >
            <span>Detection Rules</span>
          </NavLink>
          {isAdmin && (
            <NavLink
              to="/blocked-ips"
              className={({ isActive }) =>
                `${linkBase} ${
                  isActive
                    ? 'bg-brand/10 text-ink border-brand/30 shadow-glow'
                    : 'text-muted hover:text-ink hover:bg-surface2'
                }`
              }
            >
              <span>Blocked IPs</span>
            </NavLink>
          )}
        </nav>
      </div>

      <div className="p-3 border-t border-border bg-base/40">
        <div className="px-3 py-2 mb-2 rounded-lg bg-surface2/60 border border-border">
          <p className="text-xs font-mono truncate text-ink">{user?.email}</p>
          <div className="flex items-center justify-between mt-1.5">
            <span
              className={`inline-block text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded ${
                isAdmin ? 'bg-brand/15 text-brand border border-brand/30' : 'bg-surface text-muted border border-border'
              }`}
            >
              {user?.role}
            </span>
            <span className="text-[10px] font-mono text-muted">API :4000</span>
          </div>
        </div>
        <button
          onClick={logout}
          className="w-full text-left px-3 py-2 rounded-lg text-sm text-muted hover:text-danger hover:bg-danger/10 transition-colors"
        >
          Sign out
        </button>
      </div>
    </aside>
  );
}
