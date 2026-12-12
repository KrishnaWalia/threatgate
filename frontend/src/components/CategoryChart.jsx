import { BarChart, Bar, Cell, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts';

const CATEGORY_LABEL = {
  sqli: 'SQLi',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  brute_force: 'Brute Force',
  none: 'Normal',
};

const CATEGORY_COLOR = {
  sqli: '#F43F5E',
  xss: '#F59E0B',
  path_traversal: '#06B6D4',
  brute_force: '#8B5CF6',
  none: '#10B981',
};

export default function CategoryChart({ data }) {
  const chartData = data.map((d) => ({
    name: CATEGORY_LABEL[d.category] || d.category,
    count: Number(d.count),
    fill: CATEGORY_COLOR[d.category] || '#8B9BB4',
  }));

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-medium">Attacks by category (24h)</h2>
        <span className="text-[11px] font-mono text-muted">distribution</span>
      </div>
      <div className="flex-1 min-h-[180px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} layout="vertical" margin={{ left: 8, right: 16 }}>
            <CartesianGrid stroke="#1F2D42" horizontal={false} />
            <XAxis type="number" stroke="#8B9BB4" fontSize={11} allowDecimals={false} />
            <YAxis type="category" dataKey="name" stroke="#8B9BB4" fontSize={11} width={96} />
            <Tooltip
              contentStyle={{ background: '#0E1522', border: '1px solid #1F2D42', borderRadius: 10 }}
              labelStyle={{ color: '#F1F5F9' }}
              cursor={{ fill: 'rgba(6, 182, 212, 0.06)' }}
            />
            <Bar dataKey="count" radius={[0, 6, 6, 0]}>
              {chartData.map((entry, index) => (
                <Cell key={index} fill={entry.fill} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
