/** "How it works" section with architecture diagram and limitations */
export default function HowItWorks() {
  return (
    <section className="arch-section">
      <h2 style={{ marginBottom: '1.5rem' }}>How It Works</h2>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3 style={{ marginBottom: '1rem' }}>Architecture</h3>
        <div className="arch-diagram">{`
                    ┌─────────────┐
                    │ PCAP Reader │
                    └──────┬──────┘
                           │
               ┌───────────┴───────────┐
               ▼                       ▼
         ┌──────────┐           ┌──────────┐
         │   LB 0   │   ...     │   LB N   │   ← Load Balancers (hash-based dispatch)
         └────┬─────┘           └─────┬────┘
              │                       │
         ┌────┴────┐             ┌────┴────┐
         ▼         ▼             ▼         ▼
     ┌──────┐  ┌──────┐     ┌──────┐  ┌──────┐
     │ FP 0 │  │ FP 1 │     │ FP 2 │  │ FP 3 │  ← Fast Path Processors
     └──┬───┘  └──┬───┘     └──┬───┘  └──┬───┘    (DPI + rules + tracking)
        └─────────┴─────────────┴─────────┘
                          │
                   ┌──────▼──────┐
                   │ PCAP Writer │  (filtered output)
                   └─────────────┘
`}</div>

        <p style={{ marginTop: '1rem', color: 'var(--text2)', fontSize: '0.9rem' }}>
          Each <strong>Fast Path Processor</strong> independently runs connection tracking,
          protocol-level DPI (TLS SNI, HTTP Host, DNS, QUIC), application classification,
          and rule matching. Flows are consistently hashed to the same FP so per-flow
          state is never shared across threads.
        </p>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3 style={{ marginBottom: '1rem' }}>How Classification Works</h3>
        <ol style={{ paddingLeft: '1.25rem', color: 'var(--text2)', fontSize: '0.9rem', lineHeight: '2' }}>
          <li>The PCAP reader feeds packets into Load Balancer queues.</li>
          <li>LBs hash each five-tuple (src IP, src port, dst IP, dst port, protocol) to route flows consistently.</li>
          <li>FPs inspect the TLS <em>ClientHello</em> for the SNI extension, HTTP <em>Host</em> header, or DNS query domain.</li>
          <li>The extracted domain is matched against 18+ known application patterns.</li>
          <li>Once a flow is classified, the rule engine checks whether its app, domain, source IP, or port is blocked.</li>
          <li>Forwarded packets go to the PCAP writer; dropped packets are counted but not written.</li>
        </ol>
      </div>

      <div className="card" style={{ borderColor: 'var(--warn)' }}>
        <h3 style={{ marginBottom: '1rem' }}>⚠️ Known Limitations</h3>
        <ul style={{ paddingLeft: '1.25rem', color: 'var(--text2)', fontSize: '0.9rem', lineHeight: '2' }}>
          <li><strong>No live traffic blocking.</strong> This is a simulator — it analyses captured PCAP files only.</li>
          <li><strong>Classification latency.</strong> Classification happens at the first ClientHello packet; earlier packets in the same flow are always forwarded.</li>
          <li><strong>No TCP reassembly.</strong> SNI extraction works on individual packets; fragmented TLS records are not reassembled.</li>
          <li><strong>QUIC SNI is best-effort.</strong> Real QUIC traffic is encrypted; SNI is only visible in unencrypted Initial packets.</li>
          <li><strong>IPv4 only.</strong> IPv6 flows are parsed but not classified.</li>
          <li><strong>Classic PCAP only.</strong> PCAPNG format is not supported.</li>
          <li><strong>Uploads are not stored.</strong> Files are processed in memory and deleted after the request.</li>
        </ul>
      </div>
    </section>
  );
}
