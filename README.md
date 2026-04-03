# DPI Engine — Deep Packet Inspection System

A high-performance, multi-threaded **Deep Packet Inspection (DPI)** engine written in Java. Reads network traffic from PCAP files, classifies applications using TLS SNI extraction, HTTP Host parsing, and DNS query analysis, and supports real-time traffic filtering with configurable blocking rules.

## Features

- **Protocol Parsing** — Ethernet, IPv4, IPv6, TCP, UDP header dissection
- **Application Classification** — Identifies 18+ applications (Google, YouTube, Netflix, Facebook, Instagram, Twitter/X, Amazon, Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, Cloudflare, etc.)
- **Deep Packet Inspection** — TLS Client Hello SNI extraction, HTTP Host header parsing, DNS query domain extraction, QUIC Initial packet SNI extraction
- **Traffic Filtering** — Block by IP address, application type, domain (with wildcard support), destination port, or combination
- **IPv6 Support** — Full IPv6 header parsing with extension header skipping
- **QUIC Detection** — Identifies QUIC Initial packets on UDP/443 and extracts embedded TLS Client Hello SNI
- **Multi-Threaded Architecture** — Lock-free pipeline with configurable Load Balancers and Fast Path processors
- **Consistent Flow Hashing** — Same five-tuple always routes to the same processor for correct per-flow state tracking
- **Connection Tracking** — Per-flow state machine (NEW → ESTABLISHED → CLASSIFIED → BLOCKED → CLOSED) with LRU eviction
- **PCAP I/O** — Reads and writes standard Wireshark-compatible PCAP files
- **Thread-Safe Rule Management** — ReadWriteLock-based concurrent access for dynamic rule updates

## Architecture

```
                        ┌─────────────┐
                        │ PCAP Reader │
                        └──────┬──────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
              ┌──────────┐         ┌──────────┐
              │   LB 0   │         │   LB 1   │         Load Balancers
              └────┬─────┘         └─────┬────┘         (hash-based dispatch)
                   │                     │
              ┌────┴────┐          ┌─────┴───┐
              ▼         ▼          ▼         ▼
          ┌──────┐  ┌──────┐  ┌──────┐  ┌──────┐
          │ FP 0 │  │ FP 1 │  │ FP 2 │  │ FP 3 │       Fast Path Processors
          └──┬───┘  └──┬───┘  └──┬───┘  └──┬───┘       (DPI + rules + tracking)
             │         │         │         │
             └─────────┴─────────┴─────────┘
                               │
                        ┌──────▼──────┐
                        │ PCAP Writer │
                        └─────────────┘
```

Each **Fast Path Processor** independently performs:
1. Connection tracking (per-flow state machine)
2. Protocol-level DPI (SNI, HTTP Host, DNS)
3. Application classification
4. Rule matching and packet filtering

## Quick Start

### Build with Maven (recommended)

```bash
# Compile and run tests
mvn clean test

# Build JAR
mvn clean package

# Run from JAR
java -jar target/dpi-engine-1.0.0.jar input.pcap output.pcap
```

### Build with javac (no Maven required)

```bash
# Compile all source files
javac -d out src/dpi/*.java
```

### Run

```bash
# Full modular DPI engine with blocking
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-app YouTube --lbs 2 --fps 2

# Single-threaded DPI engine
java -cp out dpi.DPIEngine input.pcap output.pcap --block YouTube

# Multi-threaded monolithic engine
java -cp out dpi.DPIEngineMT input.pcap output.pcap --block YouTube

# Simple SNI extraction viewer
java -cp out dpi.MainSimple input.pcap

# Basic packet header dump
java -cp out dpi.PacketDumper input.pcap
```

### Command-Line Options (ModularDPIEngine)

| Option | Description |
|--------|-------------|
| `--block-ip <ip>` | Block traffic from a source IP |
| `--block-app <app>` | Block an application (YouTube, Netflix, etc.) |
| `--block-domain <domain>` | Block a domain pattern (supports `*.example.com` wildcards) |
| `--block-port <port>` | Block traffic to a specific destination port |
| `--rules <file>` | Load blocking rules from a file |
| `--lbs <n>` | Number of Load Balancer threads (default: 1) |
| `--fps <n>` | Number of Fast Path processors per LB (default: 2) |

### Example Output

```
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╠══════════════════════════════════════════════════════════════╣
║ Configuration:                                                ║
║   Load Balancers:      2                                       ║
║   FPs per LB:          2                                       ║
║   Total FP threads:    4                                       ║
╚══════════════════════════════════════════════════════════════╝

╔══════════════════════════════════════════════════════════════╗
║                 APPLICATION CLASSIFICATION REPORT             ║
╠══════════════════════════════════════════════════════════════╣
║ Google                1   2.3%                        ║
║ YouTube               1   2.3%                        ║
║ Facebook              1   2.3%                        ║
║ Netflix               1   2.3%                        ║
║ Instagram             1   2.3%                        ║
║ Twitter/X             1   2.3%                        ║
║ Discord               1   2.3%                        ║
║ Spotify               1   2.3%                        ║
║ ...                                                   ║
╚══════════════════════════════════════════════════════════════╝
```

## Project Structure

```
DPI_Engine_Java/
├── pom.xml                       # Maven build configuration
├── src/dpi/
│   ├── AppType.java              # Application type enum with SNI→app mapping
│   ├── FiveTuple.java            # Five-tuple identifier (IPv4 + IPv6)
│   ├── Connection.java           # Flow state machine
│   ├── PacketJob.java            # Inter-thread packet data
│   ├── PcapReader.java           # PCAP file reader/writer
│   ├── PacketParser.java         # Ethernet/IPv4/IPv6/TCP/UDP parser
│   ├── SNIExtractor.java         # TLS SNI, HTTP Host, DNS, QUIC extraction
│   ├── DPILogger.java            # Centralized logging utility
│   ├── Platform.java             # Byte-order utilities
│   ├── ThreadSafeQueue.java      # Bounded blocking queue with shutdown
│   ├── ConnectionTracker.java    # Per-FP flow table with LRU eviction
│   ├── RuleManager.java          # Thread-safe blocking rules (IP/app/domain/port)
│   ├── FastPathProcessor.java    # DPI worker thread (TLS + HTTP + DNS + QUIC)
│   ├── LoadBalancerProcessor.java# Hash-based packet distribution
│   ├── FPManager.java            # Fast Path thread manager
│   ├── LBManager.java            # Load Balancer thread manager
│   ├── GlobalConnectionTable.java# Cross-FP statistics aggregation
│   ├── ModularDPIEngine.java     # Main orchestrator with CLI
│   ├── DPIEngine.java            # Single-threaded engine
│   ├── DPIEngineMT.java          # Multi-threaded monolithic engine
│   ├── BlockingRules.java        # Simple blocking rules
│   ├── PacketDumper.java         # Basic packet viewer
│   └── MainSimple.java           # Simple SNI extraction tool
├── src/test/java/dpi/
│   ├── AppTypeTest.java          # SNI→app mapping tests
│   ├── FiveTupleTest.java        # IP parsing, equals/hashCode, IPv6
│   ├── SNIExtractorTest.java     # TLS/HTTP/DNS/QUIC extraction tests
│   ├── RuleManagerTest.java      # Rule matching, wildcards, persistence
│   ├── PacketParserTest.java     # Packet parsing, malformed data, IPv6
│   ├── ConnectionTrackerTest.java# State machine, cleanup, bidirectional
│   └── ThreadSafeQueueTest.java  # Concurrency, FIFO, shutdown
├── test/
│   └── test_dpi.pcap             # Sample PCAP with 77 packets
├── build.sh                      # Build script
└── README.md
```

## Technical Details

### Supported Protocols
- **Layer 2**: Ethernet (EtherType detection)
- **Layer 3**: IPv4 (header parsing, TTL, protocol extraction), IPv6 (40-byte header, extension header skipping)
- **Layer 4**: TCP (flags, seq/ack numbers, data offset), UDP
- **Layer 7**: TLS 1.0–1.3 (Client Hello SNI), HTTP/1.x (Host header), DNS (query domain), QUIC (Initial packet SNI)

### Thread Safety
- `ThreadSafeQueue` — Bounded blocking queue using `synchronized`/`wait`/`notifyAll`
- `RuleManager` — `ReadWriteLock` for concurrent reads, exclusive writes
- `ConnectionTracker` — Per-FP isolation (no cross-thread access needed)
- Atomic counters for statistics aggregation

### Flow State Machine
```
NEW → ESTABLISHED → CLASSIFIED → CLOSED
                  ↘ BLOCKED ↗
```

### Requirements
- Java 11 or higher
- Maven 3.6+ (for build and tests; optional — can compile with javac alone)
- JUnit 5 (managed by Maven for tests)

### Logging
The engine uses `java.util.logging` through `DPILogger` for structured, configurable log output. Log level can be changed by calling `DPILogger.setLevel()`.

## License

This project is released for educational and portfolio purposes.
