import { BarChart, Bar, XAxis, YAxis, Tooltip, Legend, ResponsiveContainer, Cell } from 'recharts';

export default function AppChart({ apps }) {
  if (!apps || apps.length === 0) return <p style={{ color: 'var(--text2)' }}>No app data</p>;

  const data = [...apps]
    .filter(a => a.packets > 0)
    .sort((a, b) => b.packets - a.packets)
    .slice(0, 20)
    .map(a => ({
      name: a.app,
      Forwarded: a.packets - a.blockedPackets,
      Blocked: a.blockedPackets,
    }));

  return (
    <ResponsiveContainer width="100%" height={Math.max(240, data.length * 36)}>
      <BarChart data={data} layout="vertical" margin={{ left: 80, right: 30 }}>
        <XAxis type="number" tick={{ fontSize: 11 }} />
        <YAxis type="category" dataKey="name" width={80} tick={{ fontSize: 11 }} />
        <Tooltip />
        <Legend />
        <Bar dataKey="Forwarded" stackId="a" fill="#60a5fa" />
        <Bar dataKey="Blocked"   stackId="a" fill="#ef4444" />
      </BarChart>
    </ResponsiveContainer>
  );
}
