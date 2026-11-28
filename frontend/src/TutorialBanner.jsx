/** First-visit quick-start tutorial with a one-click sample+preset action */
export default function TutorialBanner({ onDismiss, onTryExample, hasPresets, hasSamples }) {
  return (
    <section className="card tutorial-card" aria-label="Quick start tutorial">
      <div className="tutorial-header">
        <div>
          <span className="badge badge-blue" style={{ marginBottom: '0.4rem' }}>Quick Start Guide</span>
          <h2 style={{ marginBottom: '0.25rem' }}>New here? Simulate a blocking policy in 3 steps</h2>
          <p style={{ color: 'var(--text2)', fontSize: '0.88rem' }}>
            This tool inspects captured <code>.pcap</code> files offline to show which apps are inside and what{' '}
            <strong>would</strong> be blocked under your rules.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-ghost"
          onClick={onDismiss}
          aria-label="Dismiss tutorial"
          style={{ padding: '0.35rem 0.75rem', fontSize: '0.8rem' }}
        >
          ✕ Hide
        </button>
      </div>

      <div className="tutorial-steps">
        <div className="tutorial-step">
          <div className="tutorial-num">1</div>
          <div>
            <strong>Pick a capture</strong>
            <p>Drag &amp; drop a <code>.pcap</code> file, or choose a bundled sample from the dropdown in <em>1 · Select Input</em>.</p>
          </div>
        </div>

        <div className="tutorial-step">
          <div className="tutorial-num">2</div>
          <div>
            <strong>Choose blocking rules</strong>
            <p>Click a preset chip (e.g. <em>School Network</em>) or select apps, domains (<code>*.example.com</code>), ports, or IPs in <em>2 · Policy</em>.</p>
          </div>
        </div>

        <div className="tutorial-step">
          <div className="tutorial-num">3</div>
          <div>
            <strong>Inspect &amp; replay</strong>
            <p>Click <em>Run Analysis</em> to view blocked stats, search flows, animate the <em>Replay</em> timeline, and download the filtered <code>.pcap</code>.</p>
          </div>
        </div>
      </div>

      {hasSamples && hasPresets && (
        <div className="tutorial-actions">
          <button type="button" className="btn btn-primary" onClick={onTryExample}>
            ✨ Try Example: School Sample + School Preset
          </button>
          <span style={{ color: 'var(--text2)', fontSize: '0.8rem' }}>
            Pre-fills Step 1 &amp; Step 2 so you can click <strong>Run Analysis</strong> right away.
          </span>
        </div>
      )}
    </section>
  );
}
