import { useState } from 'react';

const PAGE_SIZE = 25;

export default function FlowsTable({ flows }) {
  const [search, setSearch] = useState('');
  const [filterApp, setFilterApp] = useState('');
  const [filterAction, setFilterAction] = useState('');
  const [sortKey, setSortKey] = useState('packets');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(0);

  if (!flows || flows.length === 0) return <p style={{ color: 'var(--text2)' }}>No flows</p>;

  const apps = [...new Set(flows.map(f => f.app))].sort();

  const toggleSort = (key) => {
    if (sortKey === key) setSortAsc(!sortAsc);
    else { setSortKey(key); setSortAsc(false); }
    setPage(0);
  };

  const filtered = flows
    .filter(f =>
      (!search || [f.src, f.dst, f.app, f.sni].some(v => v?.toLowerCase().includes(search.toLowerCase()))) &&
      (!filterApp || f.app === filterApp) &&
      (!filterAction || f.action === filterAction)
    )
    .sort((a, b) => {
      let va = a[sortKey], vb = b[sortKey];
      if (typeof va === 'string') va = va.toLowerCase(), vb = vb.toLowerCase();
      return sortAsc ? (va > vb ? 1 : -1) : (vb > va ? 1 : -1);
    });

  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);
  const paged = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  const SortBtn = ({ k, label }) => (
    <th style={{ cursor: 'pointer', userSelect: 'none' }} onClick={() => toggleSort(k)}>
      {label} {sortKey === k ? (sortAsc ? '↑' : '↓') : ''}
    </th>
  );

  return (
    <div>
      {/* Controls */}
      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '1rem' }}>
        <input type="text" placeholder="Search IP, domain, app…" style={{ flex: 1, minWidth: 160 }}
          value={search} onChange={e => { setSearch(e.target.value); setPage(0); }} aria-label="Search flows" />
        <select value={filterApp} onChange={e => { setFilterApp(e.target.value); setPage(0); }} aria-label="Filter by app">
          <option value="">All apps</option>
          {apps.map(a => <option key={a}>{a}</option>)}
        </select>
        <select value={filterAction} onChange={e => { setFilterAction(e.target.value); setPage(0); }} aria-label="Filter by action">
          <option value="">All actions</option>
          <option>FORWARD</option>
          <option>DROP</option>
        </select>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <SortBtn k="id"      label="#"      />
              <SortBtn k="src"     label="Source" />
              <SortBtn k="dst"     label="Dest"   />
              <th>Proto</th>
              <SortBtn k="app"     label="App"    />
              <th>SNI / Domain</th>
              <SortBtn k="packets" label="Pkts"   />
              <SortBtn k="bytes"   label="Bytes"  />
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {paged.map(f => (
              <tr key={f.id}>
                <td>{f.id}</td>
                <td style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}>{f.src}:{f.srcPort}</td>
                <td style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}>{f.dst}:{f.dstPort}</td>
                <td><span className="badge badge-blue">{f.proto}</span></td>
                <td>{f.app}</td>
                <td style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                    title={f.sni}>{f.sni || '—'}</td>
                <td>{f.packets?.toLocaleString()}</td>
                <td>{f.bytes?.toLocaleString()}</td>
                <td>
                  <span className={`badge ${f.action === 'DROP' ? 'badge-red' : 'badge-green'}`}>
                    {f.action}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="pagination">
          <button className="btn btn-ghost" onClick={() => setPage(p => Math.max(0, p-1))} disabled={page === 0}>‹</button>
          <span style={{ fontSize: '0.85rem', color: 'var(--text2)' }}>
            Page {page+1} / {totalPages} ({filtered.length} flows)
          </span>
          <button className="btn btn-ghost" onClick={() => setPage(p => Math.min(totalPages-1, p+1))} disabled={page >= totalPages-1}>›</button>
        </div>
      )}
    </div>
  );
}
