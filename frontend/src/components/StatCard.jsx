import { memo } from 'react';

const StatCard = memo(function StatCard({ label, value, accent = 'text-ink', barColor = 'bg-brand', hint }) {
  return (
    <div className="bg-surface/90 backdrop-blur border border-border hover:border-brand/40 rounded-xl px-4 py-3.5 transition-all duration-200 hover:-translate-y-0.5 hover:shadow-glow relative overflow-hidden">
      <div className={`absolute top-0 left-0 right-0 h-0.5 ${barColor} opacity-80`} />
      <p className="text-[11px] text-muted uppercase tracking-wider font-mono">{label}</p>
      <p className={`text-2xl font-semibold mt-1.5 tracking-tight font-mono ${accent}`}>{value}</p>
      {hint && <p className="text-xs text-muted mt-1 font-mono">{hint}</p>}
    </div>
  );
});

export default StatCard;
