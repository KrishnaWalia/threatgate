import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid, Legend } from 'recharts';

export default function TimelineChart({ data }) {
  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-medium">Allowed vs. blocked (last hour)</h2>
        <span className="text-[11px] font-mono text-muted">per minute</span>
      </div>
      <div className="flex-1 min-h-[180px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ left: -12, right: 16 }}>
            <defs>
              <linearGradient id="gradAllowed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10B981" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#10B981" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="gradBlocked" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#F43F5E" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#F43F5E" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="#1F2D42" vertical={false} />
            <XAxis dataKey="bucket" stroke="#8B9BB4" fontSize={11} />
            <YAxis stroke="#8B9BB4" fontSize={11} allowDecimals={false} />
            <Tooltip
              contentStyle={{ background: '#0E1522', border: '1px solid #1F2D42', borderRadius: 10 }}
              labelStyle={{ color: '#F1F5F9' }}
            />
            <Legend wrapperStyle={{ fontSize: 12 }} />
            <Area type="monotone" dataKey="allowed" stroke="#10B981" fill="url(#gradAllowed)" strokeWidth={2} />
            <Area type="monotone" dataKey="blocked" stroke="#F43F5E" fill="url(#gradBlocked)" strokeWidth={2} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
