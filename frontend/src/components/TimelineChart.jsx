import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from 'recharts';

export default function TimelineChart({ data }) {
  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-medium font-mono text-ink">Allowed vs. blocked (last hour)</h2>
        <span className="text-[11px] font-mono text-brand/80">[per-min]</span>
      </div>
      <div className="flex-1 min-h-[180px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ left: -12, right: 16 }}>
            <defs>
              <linearGradient id="gradAllowed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#00FF66" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#00FF66" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#FF2E54" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#FF2E54" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#163826" vertical={false} />
            <XAxis dataKey="bucket" stroke="#6D9B82" fontSize={11} />
            <YAxis stroke="#6D9B82" fontSize={11} allowDecimals={false} />
            <Tooltip
              contentStyle={{ background: '#07120D', border: '1px solid #163826', borderRadius: 10 }}
              labelStyle={{ color: '#E4FFF0' }}
            />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Area type="monotone" dataKey="allowed" stroke="#00FF66" fill="url(#gradAllowed)" strokeWidth={2} />
            <Area type="monotone" dataKey="blocked" stroke="#FF2E54" fill="url(#gradBlocked)" strokeWidth={2} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
