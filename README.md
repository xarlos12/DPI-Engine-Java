# DPI Analyzer & Policy Simulator

> **Live Demo:** _[Demo URL placeholder — deploy with Docker on any container host]_
>
> **Screenshot:** _[Screenshot placeholder — upload a `.pcap` or pick a bundled sample, apply blocking presets, inspect app breakdown, flows table, and replay timeline]_

An offline **Deep Packet Inspection (DPI) Analyzer and Policy Simulator** built with Java 17, Javalin 6, and React 18. Upload a `.pcap` capture (or choose a bundled synthetic sample), configure blocking rules by application, domain, port, or IP, inspect what **would** be blocked, replay classification events over time, and download a filtered `.pcap` file that opens in Wireshark.

> **Important:** A web application cannot block live network traffic. This tool is strictly an **offline analyzer and policy simulator** for captured PCAP files. It is stateless and does not store uploads.

## Architecture

```
                     ┌─────────────┐
                     │ PCAP Reader │
                     └──────┬──────┘
                            │
                ┌───────────┴───────────┐
                ▼                       ▼
          ┌──────────┐            ┌──────────┐
          │   LB 0   │    ...     │   LB N   │   Load Balancers (hash-based dispatch)
          └────┬─────┘            └────┬─────┘
               │                       │
          ┌────┴────┐             ┌────┴────┐
          ▼         ▼             ▼         ▼
      ┌──────┐  ┌──────┐      ┌──────┐  ┌──────┐
      │ FP 0 │  │ FP 1 │      │ FP 2 │  │ FP 3 │  Fast Path Processors
      └──┬───┘  └──┬───┘      └──┬───┘  └──┬───┘  (DPI + rules + connection tracking)
         │         │             │         │
         └─────────┴─────────────┴─────────┘
                            │
                     ┌──────▼──────┐
                     │ PCAP Writer │  (filtered .pcap + AnalysisResult JSON)
                     └─────────────┘
```

- **Backend:** Java 17, Maven, Javalin 6, Jackson, packaged as a single fat JAR (`target/dpi-engine-2.0.0.jar`).
- **Frontend:** React 18, Vite, Recharts, built to static files in `src/main/resources/public` and served from the same origin with SPA fallback.
- **CLI:** Both `dpi.ModularDPIEngine` and `dpi.DPIEngine` remain available for command-line PCAP filtering.

## Local Run

### 1. Run with Docker (recommended)

```bash
docker build -t dpi-analyzer .
docker run -p 8080:8080 dpi-analyzer
```

Open `http://localhost:8080`.

### 2. Run in Development (Backend + Frontend)

Backend:
```bash
mvn test
mvn package
java -jar target/dpi-engine-2.0.0.jar
```

Frontend (with `/api` proxied to `http://localhost:8080`):
```bash
cd frontend
npm install
npm run dev
```

### 3. Run the CLI

Compile and run tests with Maven:
```bash
mvn clean test
mvn package
```

Or compile the core engine directly with `javac`:
```bash
javac -d out src/main/java/dpi/*.java
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-app YouTube --lbs 2 --fps 2
```

Generate bundled sample captures:
```bash
java -cp target/classes dpi.tools.SampleGenerator src/main/resources/samples
```

## API Reference

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check (`{"status":"ok","version":"2.0.0"}`) |
| `GET` | `/api/apps` | List of blockable applications from `AppType` |
| `GET` | `/api/presets` | Server-defined policy presets (`school`, `office`, `strict`) |
| `GET` | `/api/samples` | List of bundled synthetic sample captures |
| `POST` | `/api/analyze` | Multipart form: `file` (`.pcap`) or `sampleId`, plus `rules` JSON `{blockApps, blockDomains, blockPorts, blockIps}`. Returns `AnalysisResult` JSON (`flows` capped at 2000, `events` capped at 5000). |
| `GET` | `/api/download/{id}` | Download the filtered `.pcap` from a recent analysis (in-memory only, 10-minute TTL, max 50 entries) |

Error responses return clean JSON (`{"error": "..."}`) with HTTP status `413` (payload too large), `415` (unsupported file extension), `422` (invalid/malformed PCAP or limit exceeded), `429` (rate limit or concurrency limit), or `504` (job timeout).

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP server port |
| `MAX_UPLOAD_MB` | `10` | Maximum `.pcap` upload size in MB |
| `MAX_PACKETS` | `100000` | Maximum packets processed per capture |
| `JOB_TIMEOUT_SEC` | `20` | Per-analysis execution timeout in seconds |
| `MAX_CONCURRENT` | `2` | Maximum concurrent analyses (excess returns `429`) |
| `RATE_LIMIT_RPM` | `20` | Requests per minute per client IP (token bucket) |
| `DOWNLOAD_MAX` | `50` | Maximum in-memory filtered PCAPs cached for download |
| `CORS_ORIGIN` | `""` | Optional `Access-Control-Allow-Origin` header (default same-origin) |

## Known Limitations

- **Offline simulation only:** Does not capture or block live network traffic.
- **Classification timing:** Application identification happens when the TLS `ClientHello`, HTTP `Host`, or DNS query packet is seen; earlier packets in that flow (e.g., TCP handshake) are forwarded.
- **No TCP reassembly:** Inspection operates on individual packet payloads; TLS `ClientHello` records split across TCP segments are not reassembled.
- **Best-effort QUIC SNI:** Real QUIC Initial packets are encrypted; SNI extraction only works on unencrypted/synthetic payloads.
- **IPv4 pipeline:** The multi-threaded analysis pipeline processes IPv4 TCP/UDP flows only.
- **Classic PCAP only:** `pcapng` and malformed captures are rejected with a `422` error.

## How I Would Scale It

1. **Horizontal worker tier:** Move PCAP parsing and DPI workers behind a job queue (e.g., Redis/SQS) so heavy captures run on stateless worker pods while the web tier stays responsive.
2. **Streaming I/O:** Stream uploaded PCAPs directly through `PcapReader` into a chunked object-store or disk-backed filtered PCAP instead of buffering the full capture and output in JVM heap.
3. **Shared artifact store:** Store filtered PCAP downloads in short-lived object storage (S3/GCS with lifecycle expiry) or Redis instead of per-instance memory so multiple replicas can serve `/api/download/{id}`.
4. **Native packet capture / eBPF:** For actual inline enforcement outside a web app, move the fast-path classifier into an eBPF/XDP or DPDK C/Rust daemon rather than JVM heap processing.
