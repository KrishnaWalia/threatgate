import { memo } from 'react';

const Tabs = memo(function Tabs({ tabs, activeTab, onChange, ariaLabel = 'Tabs' }) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="inline-flex flex-wrap rounded-lg border border-border overflow-hidden bg-base/70 text-xs font-mono"
    >
      {tabs.map((tab) => {
        const active = activeTab === tab.id;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.id)}
            className={`px-3 py-1.5 transition-colors flex items-center gap-1.5 ${
              active
                ? 'bg-brand/20 text-brand font-semibold'
                : 'text-muted hover:text-ink hover:bg-surface2/50'
            }`}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && (
              <span className="text-[10px] opacity-75">({tab.count})</span>
            )}
          </button>
        );
      })}
    </div>
  );
});

export default Tabs;
