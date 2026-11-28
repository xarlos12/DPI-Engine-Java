/** Summary metric card strip */
export default function SummaryCards({ summary }) {
  if (!summary) return null;
  const pct = (a, b) => b > 0 ? ((a / b) * 100).toFixed(1) + '%' : '0%';
  const fmt = n => n?.toLocaleString() ?? '—';

  const cards = [
    { label: 'Total Packets',  value: fmt(summary.totalPackets) },
    { label: 'Total Bytes',    value: fmt(summary.totalBytes) },
    { label: 'Flows',          value: fmt(summary.totalFlows) },
    { label: 'Classified',     value: pct(summary.classifiedFlows, summary.totalFlows) },
    { label: 'Forwarded',      value: fmt(summary.forwardedPackets) },
    { label: 'Blocked',        value: fmt(summary.droppedPackets), highlight: summary.droppedPackets > 0 },
    { label: 'Blocked Bytes',  value: fmt(summary.blockedBytes) },
    { label: 'Proc. Time',     value: summary.processingMs + ' ms' },
  ];

  return (
    <div className="summary-grid">
      {cards.map(c => (
        <div className="stat-card" key={c.label}>
          <div className="value" style={c.highlight ? { color: 'var(--danger)' } : {}}>{c.value}</div>
          <div className="label">{c.label}</div>
        </div>
      ))}
    </div>
  );
}
