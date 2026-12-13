import { memo, useState, useMemo } from 'react';

const TimelineChart = memo(function TimelineChart({ data = [] }) {
  const [hoverIdx, setHoverIdx] = useState(null);

  const geometry = useMemo(() => {
    const width = 520;
    const height = 160;
    const padX = 24;
    const padY = 16;
    if (!data.length) return { width, height, pointsAllowed: '', pointsBlocked: '', areaAllowed: '', areaBlocked: '', coords: [] };

    const maxVal = Math.max(
      1,
      ...data.map((d) => Math.max(Number(d.allowed) || 0, Number(d.blocked) || 0))
    );
    const stepX = data.length > 1 ? (width - padX * 2) / (data.length - 1) : 0;

    const coords = data.map((d, i) => {
      const x = padX + i * stepX;
      const allowed = Number(d.allowed) || 0;
      const blocked = Number(d.blocked) || 0;
      const yAllowed = height - padY - (allowed / maxVal) * (height - padY * 2);
      const yBlocked = height - padY - (blocked / maxVal) * (height - padY * 2);
      return { x, yAllowed, yBlocked, bucket: d.bucket, allowed, blocked };
    });

    const pointsAllowed = coords.map((c) => `${c.x},${c.yAllowed}`).join(' ');
    const pointsBlocked = coords.map((c) => `${c.x},${c.yBlocked}`).join(' ');
    const baseLine = height - padY;
    const firstX = coords[0].x;
    const lastX = coords[coords.length - 1].x;
    const areaAllowed = `${firstX},${baseLine} ${pointsAllowed} ${lastX},${baseLine}`;
    const areaBlocked = `${firstX},${baseLine} ${pointsBlocked} ${lastX},${baseLine}`;

    return { width, height, pointsAllowed, pointsBlocked, areaAllowed, areaBlocked, coords };
  }, [data]);

  const activePoint = hoverIdx !== null && geometry.coords[hoverIdx] ? geometry.coords[hoverIdx] : null;

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-2">
        <h2 className="text-sm font-medium font-mono text-ink">Allowed vs. blocked (last hour)</h2>
        {activePoint ? (
          <span className="text-[11px] font-mono">
            <span className="text-muted">{activePoint.bucket}: </span>
            <span className="text-brand">ok={activePoint.allowed}</span>{' '}
            <span className="text-danger">blk={activePoint.blocked}</span>
          </span>
        ) : (
          <div className="flex items-center gap-3 text-[11px] font-mono">
            <span className="text-brand">● allowed</span>
            <span className="text-danger">● blocked</span>
          </div>
        )}
      </div>

      {data.length === 0 ? (
        <div className="flex-1 flex items-center justify-center text-xs font-mono text-muted">
          No activity in the last hour.
        </div>
      ) : (
        <div className="flex-1 min-h-[160px] flex items-center">
          <svg
            viewBox={`0 0 ${geometry.width} ${geometry.height}`}
            className="w-full h-full overflow-visible"
            onMouseLeave={() => setHoverIdx(null)}
          >
            <defs>
              <linearGradient id="svgAllowed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#00FF66" stopOpacity="0.32" />
                <stop offset="100%" stopColor="#00FF66" stopOpacity="0.0" />
              </linearGradient>
              <linearGradient id="svgBlocked" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#FF2E54" stopOpacity="0.32" />
                <stop offset="100%" stopColor="#FF2E54" stopOpacity="0.0" />
              </linearGradient>
            </defs>

            <line x1="24" y1="144" x2="496" y2="144" stroke="#163826" strokeWidth="1" />
            <line x1="24" y1="80" x2="496" y2="80" stroke="#163826" strokeDasharray="4 4" strokeWidth="1" />

            {geometry.coords.length > 1 && (
              <>
                <polygon points={geometry.areaAllowed} fill="url(#svgAllowed)" />
                <polygon points={geometry.areaBlocked} fill="url(#svgBlocked)" />
                <polyline fill="none" stroke="#00FF66" strokeWidth="2.2" points={geometry.pointsAllowed} />
                <polyline fill="none" stroke="#FF2E54" strokeWidth="2.2" points={geometry.pointsBlocked} />
              </>
            )}

            {geometry.coords.map((pt, i) => (
              <g key={pt.bucket + i} onMouseEnter={() => setHoverIdx(i)} className="cursor-pointer">
                <circle cx={pt.x} cy={pt.yAllowed} r={hoverIdx === i ? 4.5 : 2.5} fill="#00FF66" />
                <circle cx={pt.x} cy={pt.yBlocked} r={hoverIdx === i ? 4.5 : 2.5} fill="#FF2E54" />
                <rect x={pt.x - 10} y="0" width="20" height={geometry.height} fill="transparent" />
              </g>
            ))}
          </svg>
        </div>
      )}
    </div>
  );
});

export default TimelineChart;
