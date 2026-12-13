export function LoadingSkeleton({ rows = 4, label = 'Loading telemetry…' }) {
  return (
    <div role="status" className="bg-surface/90 border border-border rounded-xl p-5 space-y-3">
      <div className="flex items-center gap-2 text-xs font-mono text-brand">
        <span className="h-2 w-2 rounded-full bg-brand animate-ping" />
        <span>{label}</span>
      </div>
      {Array.from({ length: rows }).map((_, idx) => (
        <div key={idx} className="h-7 rounded-lg bg-surface2/80 animate-pulse" />
      ))}
    </div>
  );
}

export function ErrorRetryBanner({ message, onRetry }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="text-sm text-danger bg-danger/10 border border-danger/35 rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-3"
    >
      <span className="font-mono text-xs">{message}</span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="text-xs font-mono px-3 py-1 rounded-lg border border-danger/40 bg-danger/15 hover:bg-danger/25 text-danger transition-colors"
        >
          ↻ Retry
        </button>
      )}
    </div>
  );
}
