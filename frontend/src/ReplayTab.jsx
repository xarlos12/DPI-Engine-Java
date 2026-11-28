import { useState, useEffect, useRef } from 'react';

/** Replay tab — animates events over time */
export default function ReplayTab({ events, flows }) {
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [tick, setTick] = useState(0);
  const intervalRef = useRef(null);

  if (!events || events.length === 0) {
    return <p style={{ color: 'var(--text2)', padding: '2rem' }}>No events to replay. Run an analysis first.</p>;
  }

  const sorted = [...events].sort((a, b) => a.ts - b.ts);
  const minTs = sorted[0].ts;
  const maxTs = sorted[sorted.length - 1].ts;
  const totalSteps = sorted.length;

  useEffect(() => {
    if (!playing) { clearInterval(intervalRef.current); return; }
    intervalRef.current = setInterval(() => {
      setTick(t => {
        if (t >= totalSteps - 1) { setPlaying(false); return t; }
        return t + 1;
      });
    }, Math.max(50, 300 / speed));
    return () => clearInterval(intervalRef.current);
  }, [playing, speed, totalSteps]);

  const visibleEvents = sorted.slice(0, tick + 1);

  // Build a map of flowId → latest event type
  const flowStates = {};
  for (const ev of visibleEvents) {
    flowStates[ev.flowId] = ev.type; // CLASSIFIED or BLOCKED
  }

  // Position flows on a 2D canvas using a simple grid
  const flowList = flows?.slice(0, 60) || [];

  return (
    <div>
      {/* Controls */}
      <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap' }}>
        <button className="btn btn-primary" onClick={() => { if (tick >= totalSteps - 1) setTick(0); setPlaying(!playing); }}>
          {playing ? '⏸ Pause' : tick >= totalSteps - 1 ? '↺ Restart' : '▶ Play'}
        </button>
        <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: 0 }}>
          Speed:
          <select value={speed} onChange={e => setSpeed(Number(e.target.value))} style={{ width: 'auto' }}>
            <option value={0.5}>0.5×</option>
            <option value={1}>1×</option>
            <option value={2}>2×</option>
            <option value={5}>5×</option>
          </select>
        </label>
        <span style={{ color: 'var(--text2)', fontSize: '0.85rem' }}>
          Event {Math.min(tick + 1, totalSteps)} / {totalSteps}
        </span>
        <button className="btn btn-ghost" onClick={() => { setTick(0); setPlaying(false); }}>Reset</button>
      </div>

      {/* Canvas */}
      <div className="replay-canvas">
        {flowList.map((flow, i) => {
          const state = flowStates[flow.id];
          const cls = state === 'BLOCKED' ? 'blocked'
                    : state === 'CLASSIFIED' ? 'classified'
                    : 'forward';
          if (!state && tick < totalSteps / 4) return null; // appear over time
          const col = i % 6;
          const row = Math.floor(i / 6);
          return (
            <div
              key={flow.id}
              className={`flow-node ${cls}`}
              style={{ left: `${col * 16 + 1}%`, top: `${row * 48 + 10}px` }}
              title={`${flow.app} — ${flow.src}:${flow.srcPort} → ${flow.dst}:${flow.dstPort}`}
            >
              {flow.app} {state === 'BLOCKED' ? '🚫' : state === 'CLASSIFIED' ? '✓' : '…'}
            </div>
          );
        })}
        {flowList.length === 0 && (
          <p style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%,-50%)', color: 'var(--text2)' }}>
            No flows to show
          </p>
        )}
      </div>

      <div className="chip-row" style={{ marginTop: '1rem', fontSize: '0.8rem', gap: '1rem' }}>
        <span className="badge badge-blue">■ Classified</span>
        <span className="badge badge-red">■ Blocked</span>
        <span className="badge badge-gray">■ Unclassified</span>
      </div>
    </div>
  );
}
