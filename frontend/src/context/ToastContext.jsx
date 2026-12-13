import { createContext, useContext, useState, useCallback, useRef } from 'react';

const ToastContext = createContext(null);

const TYPE_STYLES = {
  success: 'border-brand/50 bg-surface text-brand shadow-glow',
  error: 'border-danger/50 bg-surface text-danger shadow-dangerGlow',
  warning: 'border-warn/50 bg-surface text-warn',
  info: 'border-accent/50 bg-surface text-accent',
};

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const idRef = useRef(1);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback(
    (message, type = 'info', durationMs = 3500) => {
      const id = idRef.current++;
      setToasts((prev) => [...prev.slice(-4), { id, message, type }]);
      if (durationMs > 0) {
        setTimeout(() => dismissToast(id), durationMs);
      }
      return id;
    },
    [dismissToast]
  );

  return (
    <ToastContext.Provider value={{ addToast, dismissToast }}>
      {children}
      <div
        aria-live="polite"
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-4 sm:px-0"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            role="status"
            className={`pointer-events-auto border rounded-xl px-4 py-3 text-xs font-mono flex items-center justify-between gap-3 backdrop-blur ${
              TYPE_STYLES[toast.type] || TYPE_STYLES.info
            }`}
          >
            <span className="leading-relaxed">{toast.message}</span>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(toast.id)}
              className="text-muted hover:text-ink px-1"
            >
              ✕
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    return { addToast: () => {}, dismissToast: () => {} };
  }
  return ctx;
}
