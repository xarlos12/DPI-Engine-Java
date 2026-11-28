import { useState, useEffect } from 'react';
import { api } from './api.js';
import UploadCard from './UploadCard.jsx';
import SummaryCards from './SummaryCards.jsx';
import AppChart from './AppChart.jsx';
import FlowsTable from './FlowsTable.jsx';
import ReplayTab from './ReplayTab.jsx';
import HowItWorks from './HowItWorks.jsx';
import TutorialBanner from './TutorialBanner.jsx';

export default function App() {
  // --- Setup data ---
  const [presets, setPresets]   = useState([]);
  const [samples, setSamples]   = useState([]);
  const [appList, setAppList]   = useState([]);

  // --- Form state ---
  const [file, setFile]             = useState(null);
  const [sampleId, setSampleId]     = useState('');
  const [selectedPreset, setPreset] = useState('');
  const [blockApps, setBlockApps]   = useState([]);
  const [blockDomains, setDomains]  = useState('');
  const [blockPorts, setPorts]      = useState('');
  const [blockIps, setIps]          = useState('');

  // --- Result state ---
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [tab, setTab] = useState('summary');
  const [showTutorial, setShowTutorial] = useState(() => {
    try { return localStorage.getItem('dpi_tutorial_dismissed') !== '1'; }
    catch { return true; }
  });

  const dismissTutorial = () => {
    setShowTutorial(false);
    try { localStorage.setItem('dpi_tutorial_dismissed', '1'); } catch {}
  };

  const openTutorial = () => {
    setShowTutorial(true);
    try { localStorage.removeItem('dpi_tutorial_dismissed'); } catch {}
  };

  const tryExample = () => {
    setFile(null);
    setSampleId('school');
    applyPreset('school');
    setError('');
  };

  // --- Load setup data ---
  useEffect(() => {
    api.presets().then(setPresets).catch(() => {});
    api.samples().then(setSamples).catch(() => {});
    api.apps().then(setAppList).catch(() => {});
  }, []);

  // --- Apply preset ---
  const applyPreset = (p) => {
    const found = presets.find(pr => pr.id === p);
    if (found) {
      setBlockApps(found.blockApps || []);
      setPreset(p);
    }
  };

  const toggleApp = (appName) => {
    setBlockApps(prev =>
      prev.includes(appName) ? prev.filter(a => a !== appName) : [...prev, appName]);
    setPreset('');
  };

  // --- Submit ---
  const handleRun = async () => {
    if (!file && !sampleId) { setError('Please upload a file or choose a sample.'); return; }
    setError(''); setLoading(true); setResult(null);

    try {
      const form = new FormData();
      if (file)     form.append('file', file);
      if (sampleId) form.append('sampleId', sampleId);

      const rules = {
        blockApps,
        blockDomains: blockDomains.split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
        blockPorts:   blockPorts.split(/[\n,]+/).map(s => parseInt(s.trim())).filter(n => !isNaN(n)),
        blockIps:     blockIps.split(/[\n,]+/).map(s => s.trim()).filter(Boolean),
      };
      form.append('rules', JSON.stringify(rules));

      const res = await api.analyze(form);
      setResult(res);
      setTab('summary');
    } catch (e) {
      const status = e.status;
      if (status === 429) setError('Server busy or rate limit reached — please wait and try again.');
      else if (status === 413) setError('File is too large (max 10 MB).');
      else if (status === 415) setError('Only .pcap files are accepted.');
      else if (status === 504) setError('Analysis timed out (> 20 s).');
      else setError(e.message || 'Analysis failed');
    } finally {
      setLoading(false);
    }
  };

  // --- Render ---
  return (
    <div className="app">
      <header>
        <div className="logo">🔬 DPI Analyzer</div>
        <div className="tagline">Upload a capture. See which apps are inside. Simulate blocking policies.</div>
        {!showTutorial && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={openTutorial}
            style={{ marginLeft: 'auto', padding: '0.35rem 0.85rem', fontSize: '0.82rem' }}
          >
            ? Tutorial
          </button>
        )}
      </header>

      <main>
        {/* ---- Privacy notice ---- */}
        <div className="alert alert-info" style={{ marginBottom: '1.5rem' }}>
          🔒 <strong>Privacy:</strong> Uploads are processed in memory only and deleted immediately after analysis.
          Do not upload captures containing sensitive personal information.
          This tool is a <strong>policy simulator</strong> — it does not block live traffic.
        </div>

        {/* ---- Quick-start tutorial ---- */}
        {showTutorial && (
          <TutorialBanner
            onDismiss={dismissTutorial}
            onTryExample={tryExample}
            hasPresets={presets.length > 0}
            hasSamples={samples.length > 0}
          />
        )}

        {/* ---- Upload + Policy grid ---- */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(320px,1fr))', gap: '1.5rem', marginBottom: '1.5rem' }}>
          {/* Upload card */}
          <div className="card">
            <h2>1 · Select Input</h2>
            <UploadCard onFile={f => { setFile(f); setSampleId(''); }} file={file} />

            {samples.length > 0 && (
              <div style={{ marginTop: '1rem' }}>
                <label>Or choose a sample capture:</label>
                <select value={sampleId}
                  onChange={e => { setSampleId(e.target.value); setFile(null); }}
                  aria-label="Sample capture">
                  <option value="">— choose a sample —</option>
                  {samples.map(s => (
                    <option key={s.id} value={s.id}>{s.name} ({s.packets} pkts)</option>
                  ))}
                </select>
                {sampleId && <p style={{ color: 'var(--text2)', fontSize: '0.8rem', marginTop: '0.25rem' }}>
                  {samples.find(s => s.id === sampleId)?.description}
                </p>}
              </div>
            )}
          </div>

          {/* Policy panel */}
          <div className="card">
            <h2>2 · Policy</h2>

            {/* Preset chips */}
            <div className="form-group">
              <label>Presets</label>
              <div className="chip-row">
                {presets.map(p => (
                  <button
                    key={p.id}
                    className={`chip${selectedPreset === p.id ? ' selected' : ''}`}
                    onClick={() => applyPreset(p.id)}
                    aria-pressed={selectedPreset === p.id}
                  >{p.name}</button>
                ))}
                {selectedPreset && (
                  <button className="chip" onClick={() => { setPreset(''); setBlockApps([]); }}>✕ Clear</button>
                )}
              </div>
            </div>

            {/* App multi-select chips */}
            <div className="form-group">
              <label>Block Apps ({blockApps.length} selected)</label>
              <div className="chip-row" style={{ maxHeight: 120, overflowY: 'auto' }}>
                {appList.map(a => (
                  <button
                    key={a.id}
                    className={`chip${blockApps.includes(a.name) ? ' selected' : ''}`}
                    onClick={() => toggleApp(a.name)}
                    aria-pressed={blockApps.includes(a.name)}
                  >{a.name}</button>
                ))}
              </div>
            </div>

            <div className="form-group">
              <label>Block Domains (one per line, wildcards ok: *.example.com)</label>
              <textarea
                rows={3}
                style={{ width: '100%', background: 'var(--surface)', border: '1px solid var(--border)',
                         color: 'var(--text)', borderRadius: 6, padding: '0.4rem 0.75rem', fontSize: '0.85rem',
                         fontFamily: 'monospace', resize: 'vertical' }}
                value={blockDomains}
                onChange={e => setDomains(e.target.value)}
                placeholder="youtube.com&#10;*.tiktok.com"
                aria-label="Block domains"
              />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
              <div className="form-group">
                <label>Block Ports (comma-separated)</label>
                <input type="text" value={blockPorts} onChange={e => setPorts(e.target.value)}
                  placeholder="443, 8080" aria-label="Block ports" />
              </div>
              <div className="form-group">
                <label>Block IPs (comma-separated)</label>
                <input type="text" value={blockIps} onChange={e => setIps(e.target.value)}
                  placeholder="1.2.3.4" aria-label="Block IPs" />
              </div>
            </div>

            <button
              className="btn btn-primary"
              style={{ width: '100%', justifyContent: 'center', marginTop: '0.5rem', fontSize: '1rem', padding: '0.75rem' }}
              onClick={handleRun}
              disabled={loading || (!file && !sampleId)}
              aria-busy={loading}
            >
              {loading ? <><span className="spinner" />&nbsp;Analyzing…</> : '▶ Run Analysis'}
            </button>
          </div>
        </div>

        {/* ---- Error ---- */}
        {error && <div className="alert alert-error" role="alert">{error}</div>}

        {/* ---- Results ---- */}
        {result && (
          <div>
            {/* Notes / warnings */}
            {result.notes?.length > 0 && (
              <div className="alert alert-info" style={{ marginBottom: '1rem' }}>
                {result.notes.map((n, i) => <div key={i}>ℹ {n}</div>)}
              </div>
            )}

            {/* Download button */}
            {result.downloadId && (
              <div style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '1rem' }}>
                <a
                  href={api.downloadUrl(result.downloadId)}
                  className="btn btn-primary"
                  download="filtered.pcap"
                >
                  ⬇ Download Filtered PCAP
                </a>
                <span style={{ color: 'var(--text2)', fontSize: '0.8rem' }}>
                  Link expires in 10 minutes · Opens in Wireshark
                </span>
              </div>
            )}

            {/* Tabs */}
            <div className="tabs" role="tablist">
              {['summary','apps','domains','flows','replay'].map(t => (
                <button key={t} role="tab" aria-selected={tab === t}
                  className={`tab-btn${tab === t ? ' active' : ''}`}
                  onClick={() => setTab(t)}>
                  {t === 'summary' ? '📊 Summary'
                 : t === 'apps'    ? '📱 Apps'
                 : t === 'domains' ? '🌐 Domains'
                 : t === 'flows'   ? '🔀 Flows'
                 :                   '▶ Replay'}
                </button>
              ))}
            </div>

            <div role="tabpanel">
              {tab === 'summary' && (
                <>
                  <SummaryCards summary={result.summary} />
                  <div className="card">
                    <h2>Application Breakdown</h2>
                    <AppChart apps={result.apps} />
                  </div>
                </>
              )}

              {tab === 'apps' && (
                <div className="card">
                  <h2>Applications</h2>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>App</th><th>Flows</th><th>Packets</th><th>Bytes</th>
                          <th>Blocked Pkts</th><th>Blocked Bytes</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.apps.map(a => (
                          <tr key={a.app}>
                            <td><strong>{a.app}</strong></td>
                            <td>{a.flows}</td>
                            <td>{a.packets?.toLocaleString()}</td>
                            <td>{a.bytes?.toLocaleString()}</td>
                            <td>{a.blockedPackets > 0
                              ? <span className="badge badge-red">{a.blockedPackets.toLocaleString()}</span>
                              : '—'}</td>
                            <td>{a.blockedBytes > 0
                              ? <span className="badge badge-red">{a.blockedBytes.toLocaleString()}</span>
                              : '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {tab === 'domains' && (
                <div className="card">
                  <h2>Top Domains</h2>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr><th>Domain</th><th>App</th><th>Flows</th><th>Packets</th><th>Bytes</th><th>Status</th></tr>
                      </thead>
                      <tbody>
                        {result.domains?.slice(0, 100).map((d, i) => (
                          <tr key={i}>
                            <td style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}>{d.domain}</td>
                            <td>{d.app}</td>
                            <td>{d.flows}</td>
                            <td>{d.packets?.toLocaleString()}</td>
                            <td>{d.bytes?.toLocaleString()}</td>
                            <td>
                              <span className={`badge ${d.blocked ? 'badge-red' : 'badge-green'}`}>
                                {d.blocked ? 'Blocked' : 'Allowed'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {tab === 'flows' && (
                <div className="card">
                  <h2>Flows</h2>
                  <FlowsTable flows={result.flows} />
                </div>
              )}

              {tab === 'replay' && (
                <div className="card">
                  <h2>Traffic Replay</h2>
                  <ReplayTab events={result.events} flows={result.flows} />
                </div>
              )}
            </div>
          </div>
        )}

        {/* ---- Loading empty state ---- */}
        {loading && !result && (
          <div style={{ textAlign: 'center', padding: '4rem', color: 'var(--text2)' }}>
            <div className="spinner" style={{ width: '2.5rem', height: '2.5rem', margin: '0 auto 1rem' }} />
            <p>Analyzing packets…</p>
          </div>
        )}

        {/* ---- How it works ---- */}
        <HowItWorks />
      </main>

      <footer>
        <p>DPI Analyzer v2.0 — Policy simulator only. Does not block live traffic. For educational and portfolio purposes.</p>
      </footer>
    </div>
  );
}
