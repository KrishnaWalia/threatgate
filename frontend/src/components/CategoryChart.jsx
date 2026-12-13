import { BarChart, Bar, Cell, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts';

const CATEGORY_LABEL = {
  sqli: 'SQLi',
  xss: 'XSS',
  path_traversal: 'Path Traversal',
  brute_force: 'Brute Force',
  none: 'Normal',
};

const CATEGORY_COLOR = {
  sqli: '#FF2E54',
  xss: '#FFB800',
  path_traversal: '#00E5FF',
  brute_force: '#A855F7',
  none: '#00FF66',
};

export default function CategoryChart({ data }) {
  const chartData = data.map((d) => ({
    name: CATEGORY_LABEL[d.category] || d.category,
    count: Number(d.count),
    fill: CATEGORY_COLOR[d.category] || '#6D9B82',
  }));

  return (
    <div className="bg-surface/90 backdrop-blur border border-border rounded-xl p-4 h-full flex flex-col">
      <div className="flex items-center justify-between mb-3">
        <h2 className="text-sm font-medium font-mono text-ink">Attacks by category (24h)</h2>
        <span className="text-[11px] font-mono text-brand/80">[telemetry]</span>
      </div>
      <div className="flex-1 min-h-[180px]">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={chartData} layout="vertical" margin={{ left: 8, right: 16 }}>
            <CartesianGrid stroke="#163826" horizontal={false} />
            <XAxis type="number" stroke="#6D9B82" fontSize={11} allowDecimals={false} />
            <YAxis type="category" dataKey="name" stroke="#6D9B82" fontSize={11} width={96} />
            <Tooltip
              contentStyle={{ background: '#07120D', border: '1px solid #163826', borderRadius: 10 }}
              labelStyle={{ color: '#E4FFF0' }}
              cursor={{ fill: 'rgba(0, 255, 102, 0.06)' }}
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
