import { useEffect } from 'react';

export default function Modal({ open, title, onClose, children, footer }) {
  useEffect(() => {
    if (!open) return undefined;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    function handleKeyDown(e) {
      if (e.key === 'Escape') {
        onClose();
      }
    }
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg bg-surface border border-brand/35 rounded-2xl shadow-glow overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-3.5 border-b border-border bg-surface2/70 flex items-center justify-between">
          <h2 className="text-sm font-mono font-bold text-brand">{title}</h2>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="text-xs font-mono text-muted hover:text-ink px-2 py-0.5 rounded border border-border"
          >
            ESC
          </button>
        </div>
        <div className="p-5 text-sm">{children}</div>
        {footer && (
          <div className="px-5 py-3 border-t border-border bg-base/60 flex items-center justify-end gap-2">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
