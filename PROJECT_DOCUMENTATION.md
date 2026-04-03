# DPI Engine — Java Implementation

## Project Overview

A **Deep Packet Inspection (DPI) Engine** ported from C++ to Java. It reads network traffic from **PCAP** capture files (Wireshark format), inspects every packet at the application layer, classifies flows by application (YouTube, Google, Netflix, etc.), enforces blocking rules, and writes filtered output to a new PCAP file.

The engine supports **single-threaded**, **multi-threaded**, and **modular multi-threaded** execution modes.

---

## Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌──────────────────┐     ┌──────────────────┐
│  PCAP File   │────▶│   Reader Thread   │────▶│  Load Balancers   │────▶│  Fast Path (DPI)  │
│ (input.pcap) │     │  (PcapReader)     │     │  (LBManager)      │     │  (FPManager)      │
└─────────────┘     └──────────────────┘     └──────────────────┘     └────────┬─────────┘
                                                                                │
                                                                     ┌──────────▼─────────┐
                                                                     │   Output Writer     │
                                                                     │  (output.pcap)      │
                                                                     └────────────────────┘
```

### Multi-Threaded Pipeline

```
Reader Thread ──▶ LB₀ ──▶ FP₀, FP₁
                  LB₁ ──▶ FP₂, FP₃  ──▶ Output Writer
```

- **Reader Thread** — reads raw packets from the PCAP file
- **Load Balancers (LBs)** — hash the five-tuple and distribute packets to the correct Fast Path
- **Fast Paths (FPs)** — perform the actual DPI: connection tracking, SNI extraction, rule matching
- **Output Writer** — writes forwarded packets to the output PCAP

Consistent hashing guarantees all packets of the same flow land on the same FP, ensuring correct connection tracking.

---

## Project Structure

```
DPI_Engine_Java/
├── pom.xml                          # Maven build (Java 11, JUnit 5)
├── build.sh                         # Quick build + verify script
├── README.md                        # Original README
├── PROJECT_DOCUMENTATION.md         # ← This file
├── src/
│   ├── main/java/dpi/               # 23 source files
│   │   ├── ModularDPIEngine.java    # ★ Main entry — modular multi-threaded engine
│   │   ├── DPIEngine.java           # Single-threaded engine
│   │   ├── DPIEngineMT.java         # Monolithic multi-threaded engine
│   │   ├── PacketParser.java        # Ethernet/IPv4/IPv6/TCP/UDP parser
│   │   ├── SNIExtractor.java        # TLS SNI, HTTP Host, DNS query, QUIC extraction
│   │   ├── PcapReader.java          # PCAP file I/O (read & write)
│   │   ├── RuleManager.java         # Thread-safe blocking rules (IP/app/domain/port)
│   │   ├── BlockingRules.java       # Simpler blocking rules (used by older engines)
│   │   ├── ConnectionTracker.java   # Per-FP flow table with LRU eviction
│   │   ├── GlobalConnectionTable.java # Aggregated stats across all FPs
│   │   ├── FastPathProcessor.java   # DPI worker thread
│   │   ├── LoadBalancerProcessor.java # Packet distributor thread
│   │   ├── FPManager.java           # Creates/manages FP threads
│   │   ├── LBManager.java           # Creates/manages LB threads
│   │   ├── FiveTuple.java           # (srcIP, dstIP, srcPort, dstPort, protocol)
│   │   ├── Connection.java          # Flow state: NEW → ESTABLISHED → CLASSIFIED → CLOSED
│   │   ├── PacketJob.java           # Packet + metadata passed between threads
│   │   ├── ThreadSafeQueue.java     # Bounded blocking queue (synchronized)
│   │   ├── AppType.java             # Enum of 22 app types + SNI-to-app mapping
│   │   ├── DPILogger.java           # Centralized java.util.logging wrapper
│   │   ├── Platform.java            # Byte-order conversion utilities
│   │   ├── MainSimple.java          # Minimal entry point — just parse + extract SNI
│   │   └── PacketDumper.java        # Print packet headers (no DPI)
│   └── test/java/dpi/               # 7 JUnit 5 test files
│       ├── AppTypeTest.java
│       ├── ConnectionTrackerTest.java
│       ├── FiveTupleTest.java
│       ├── PacketParserTest.java
│       ├── RuleManagerTest.java
│       ├── SNIExtractorTest.java
│       └── ThreadSafeQueueTest.java
└── test/
    └── test_dpi.pcap                # Sample capture for testing
```

---

## Core Components — Detailed Breakdown

### 1. Packet Parsing — `PacketParser.java` (432 lines)

Parses raw bytes into structured fields. Supports the full Ethernet → IP → Transport stack:

| Layer | Support |
|-------|---------|
| **Data Link** | Ethernet II (14-byte header), MAC extraction |
| **Network** | IPv4 (variable IHL), **IPv6** (with extension header skipping) |
| **Transport** | TCP (flags, seq/ack, data offset), UDP |
| **Protocols** | ICMP (proto 1), TCP (6), UDP (17), ICMPv6 (58) |

**Key output** — `ParsedPacket` struct with:
- Source/destination MAC, IP (string), ports
- TCP flags, sequence/acknowledgement numbers
- Payload offset and length
- IPv6 flag

### 2. SNI Extraction — `SNIExtractor.java` (386 lines)

Extracts the domain/hostname from encrypted and unencrypted traffic:

| Protocol | Method | Details |
|----------|--------|---------|
| **TLS/HTTPS** | SNI from Client Hello | Parses TLS record → handshake → extensions → `server_name` |
| **HTTP** | `Host` header | Searches for `Host:` in the request line |
| **DNS** | Query domain | Decodes the QNAME from the DNS question section |
| **QUIC** | SNI from Initial packet | Scans for embedded TLS Client Hello within the QUIC payload |

### 3. Application Classification — `AppType.java` (172 lines)

An enum of **22 application types** with substring-based domain matching:

```
UNKNOWN, HTTP, HTTPS, DNS, TLS, QUIC,
GOOGLE, FACEBOOK, YOUTUBE, TWITTER, INSTAGRAM, NETFLIX,
AMAZON, MICROSOFT, APPLE, WHATSAPP, TELEGRAM, TIKTOK,
SPOTIFY, ZOOM, DISCORD, GITHUB, CLOUDFLARE
```

`AppType.sniToAppType("www.youtube.com")` → `YOUTUBE`

The matching order is carefully arranged to avoid false positives (e.g., YouTube is checked before Google, Netflix before Twitter).

### 4. Connection Tracking — `ConnectionTracker.java` (223 lines)

Maintains a per-FP flow table (`HashMap<FiveTuple, Connection>`):

- **State machine**: `NEW → ESTABLISHED → CLASSIFIED → BLOCKED → CLOSED`
- **Bidirectional matching**: checks both forward and reverse tuples
- **LRU eviction**: when the table reaches `maxConnections` (default 100,000), the oldest flow is evicted
- **Stale cleanup**: removes timed-out and closed connections
- **Statistics**: active count, total seen, classified, blocked

### 5. Rule Management — `RuleManager.java` (435 lines)

Thread-safe (ReadWriteLock) blocking rules with four dimensions:

| Rule Type | Example | Match Logic |
|-----------|---------|-------------|
| **IP** | `192.168.1.100` | Exact source IP match |
| **App** | `YouTube` | AppType enum match |
| **Domain** | `*.facebook.com` | Wildcard/substring match |
| **Port** | `443` | Exact destination port match |

Features:
- Save/load rules to/from file
- `shouldBlock()` returns a `BlockReason` with type and detail
- Stats tracking (counts per rule type)

### 6. PCAP I/O — `PcapReader.java` (199 lines)

Reads and writes standard PCAP (libpcap) files:

- Auto-detects byte order via magic number (`0xA1B2C3D4` / `0xD4C3B2A1`)
- Reads global header (24 bytes) + per-packet headers (16 bytes)
- Writes output with matching header format
- Sanity checks on packet length (max 65535)

### 7. Five-Tuple — `FiveTuple.java` (152 lines)

The flow identifier: `(srcIP, dstIP, srcPort, dstPort, protocol)`

- Supports both **IPv4** (int-based) and **IPv6** (string-based)
- Consistent hashing via Boost-style hash combining (`0x9e3779b9`)
- `reverse()` method for bidirectional flow matching
- IP string ↔ int conversion utilities

### 8. Thread-Safe Queue — `ThreadSafeQueue.java` (134 lines)

A generic bounded blocking queue for inter-thread communication:

- Explicit `synchronized` / `wait()` / `notifyAll()` (faithful C++ port)
- Blocking `push()` and `pop()` with backpressure
- Non-blocking `tryPush()` and `popWithTimeout()`
- Graceful `shutdown()` wakes all waiting threads

---

## Engine Variants

### `DPIEngine.java` — Single-Threaded (296 lines)

The simplest version. Reads packets sequentially, classifies each one, applies rules, and writes output. Good for small captures or debugging.

```
java -cp out dpi.DPIEngine input.pcap output.pcap --block-app YouTube --block-ip 10.0.0.1
```

### `DPIEngineMT.java` — Multi-Threaded Monolithic (542 lines)

Self-contained multi-threaded engine with internal `Packet`, `FlowEntry`, `Stats`, `FastPath`, and `LoadBalancer` inner classes. All threading logic is in one file.

```
java -cp out dpi.DPIEngineMT input.pcap output.pcap --lbs 2 --fps 2 --block-domain youtube.com
```

### `ModularDPIEngine.java` — Multi-Threaded Modular (601 lines) ★ Recommended

The production-quality engine using all the modular components (`RuleManager`, `FPManager`, `LBManager`, `GlobalConnectionTable`, `FastPathProcessor`, `LoadBalancerProcessor`).

```
java -cp out dpi.ModularDPIEngine input.pcap output.pcap \
  --block-app YouTube \
  --block-ip 10.0.0.1 \
  --block-domain facebook.com \
  --block-port 8080 \
  --lbs 2 --fps 2 \
  --rules rules.txt \
  --verbose
```

### Utility Entry Points

| Class | Purpose |
|-------|---------|
| `MainSimple` | Parse packets + extract SNI (no blocking, no output) |
| `PacketDumper` | Print packet headers (no DPI at all) |

---

## CLI Options

| Option | Description | Engine(s) |
|--------|-------------|-----------|
| `--block-ip <ip>` | Block traffic from source IP | All |
| `--block-app <app>` | Block application (e.g., YouTube, Netflix) | All |
| `--block-domain <dom>` | Block domain (substring match) | All |
| `--block-port <port>` | Block destination port | Modular, MT |
| `--lbs <n>` | Number of load balancer threads (default: 2) | Modular, MT |
| `--fps <n>` | FP threads per load balancer (default: 2) | Modular, MT |
| `--rules <file>` | Load rules from file | Modular |
| `--verbose` | Enable verbose/debug logging | Modular |
| `--log-level <level>` | Set log level (FINE, INFO, WARNING) | Modular |

---

## How DPI Works — Packet Flow

```mermaid
flowchart TD
    A[Read Packet from PCAP] --> B[Parse Headers]
    B --> C{IPv4 or IPv6?}
    C -->|IPv4| D[Extract IPs, ports, protocol]
    C -->|IPv6| E[Skip extension headers, extract IPs]
    D --> F[Build FiveTuple]
    E --> F
    F --> G[Look up / Create Connection]
    G --> H{Payload present?}
    H -->|Yes| I[Inspect Payload]
    H -->|No| M[Update Stats]
    I --> J{TCP port 443?}
    I --> K{TCP port 80?}
    I --> L{UDP port 53?}
    I --> Q{UDP port 443?}
    J -->|TLS Client Hello| N[Extract SNI]
    K -->|HTTP Request| O[Extract Host Header]
    L -->|DNS Query| P[Extract Domain]
    Q -->|QUIC Initial| R[Extract QUIC SNI]
    N --> S[Map SNI → AppType]
    O --> S
    P --> S
    R --> S
    S --> T{Check Rules}
    T -->|Blocked| U[DROP Packet]
    T -->|Allowed| V[FORWARD Packet → Output]
    M --> T
```

---

## Build & Run

### Maven Build

```bash
# Compile
mvn compile

# Run tests
mvn test

# Package JAR
mvn package

# Run
java -cp target/dpi-engine-1.0.0.jar dpi.ModularDPIEngine input.pcap output.pcap
```

### Shell Script Build

```bash
chmod +x build.sh
./build.sh

# Run
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-app YouTube
```

---

## Test Suite

7 JUnit 5 test classes covering the core components:

| Test Class | Tests |
|------------|-------|
| `AppTypeTest` | SNI-to-app mapping, display names, `fromString()` |
| `ConnectionTrackerTest` | Flow creation, bidirectional lookup, LRU eviction, stale cleanup |
| `FiveTupleTest` | Equality, hashing, reverse, IPv4/IPv6, IP parsing |
| `PacketParserTest` | Ethernet/IPv4/IPv6/TCP/UDP parsing, malformed packets |
| `RuleManagerTest` | IP/app/domain/port blocking, wildcards, save/load |
| `SNIExtractorTest` | TLS Client Hello, HTTP Host, DNS query, QUIC SNI extraction |
| `ThreadSafeQueueTest` | Push/pop, blocking, timeout, shutdown, bounded capacity |

Run tests:
```bash
mvn test
```

---

## Technology Stack

| Component | Technology |
|-----------|------------|
| Language | Java 11 |
| Build | Maven 3 |
| Testing | JUnit Jupiter 5.10.2 |
| Logging | `java.util.logging` (wrapped by `DPILogger`) |
| Concurrency | `java.util.concurrent`, `synchronized` / `wait` / `notify` |
| I/O | `java.io` (DataInputStream/DataOutputStream), `java.nio.ByteBuffer` |
| Origin | Ported from C++ DPI engine |

---

## Supported Applications

The engine can identify and classify traffic for these 22 application types:

| Application | Domain Patterns |
|-------------|----------------|
| Google | `google`, `gstatic`, `googleapis`, `ggpht`, `gvt1` |
| YouTube | `youtube`, `ytimg`, `youtu.be`, `yt3.ggpht` |
| Facebook | `facebook`, `fbcdn`, `fb.com`, `fbsbx`, `meta.com` |
| Instagram | `instagram`, `cdninstagram` |
| WhatsApp | `whatsapp`, `wa.me` |
| Twitter/X | `twitter`, `twimg`, `x.com`, `t.co` |
| Netflix | `netflix`, `nflxvideo`, `nflximg` |
| Amazon | `amazon`, `amazonaws`, `cloudfront`, `aws` |
| Microsoft | `microsoft`, `msn.com`, `office`, `azure`, `live.com`, `outlook`, `bing` |
| Apple | `apple`, `icloud`, `mzstatic`, `itunes` |
| Telegram | `telegram`, `t.me` |
| TikTok | `tiktok`, `tiktokcdn`, `musical.ly`, `bytedance` |
| Spotify | `spotify`, `scdn.co` |
| Zoom | `zoom` |
| Discord | `discord`, `discordapp` |
| GitHub | `github`, `githubusercontent` |
| Cloudflare | `cloudflare`, `cf-` |

---

## Key Design Decisions

1. **Faithful C++ Port** — all classes and algorithms closely mirror the original C++ implementation, including the hash combining strategy and byte-order handling.

2. **Three Engine Tiers** — allows users to choose between simplicity (`DPIEngine`), monolithic performance (`DPIEngineMT`), and modular extensibility (`ModularDPIEngine`).

3. **Consistent Hashing** — five-tuple hash ensures all packets of a flow reach the same FP thread, which is critical for correct connection tracking and DPI analysis.

4. **LRU Eviction** — prevents unbounded memory growth by evicting the oldest connection when the flow table is full.

5. **ReadWriteLock** — `RuleManager` and `GlobalConnectionTable` use ReadWriteLocks for concurrent read access with exclusive write access, matching C++'s `shared_mutex`.

6. **IPv6 Support** — `FiveTuple` and `PacketParser` handle both IPv4 and IPv6, including extension header skipping.

7. **QUIC Detection** — the engine can identify QUIC traffic and extract the embedded TLS Client Hello SNI from QUIC Initial packets.
