# DPI Engine Java — Complete Project Walkthrough

## What is this project?

This is a **Deep Packet Inspection (DPI) Engine** — a tool that reads recorded network traffic, looks inside every packet, figures out *which application* generated that traffic (YouTube, Netflix, Google, etc.), and can **block** traffic from specific apps/domains/IPs.

Think of it like a **smart firewall** that doesn't just look at IP addresses, but actually peeks inside the packets to understand *what app* is talking.

---

## Key Concepts You Need to Know First

### What is a PCAP file?

A **PCAP** (Packet CAPture) file is a recording of network traffic. When you browse the web, every piece of data your computer sends/receives travels as **packets**. Tools like **Wireshark** or **tcpdump** can record these packets into a `.pcap` file.

- It's like a **video recording**, but for network traffic instead of your screen
- Each packet in the file has: a timestamp, a length, and the raw bytes
- The file starts with a 24-byte **global header** (magic number, version, etc.)
- Then each packet has a 16-byte **per-packet header** + the actual packet data

### What is `test_dpi.pcap`?

The file at `test/test_dpi.pcap` is a **sample PCAP file** included with the project — it contains **77 pre-recorded network packets**. It's there so you can test the DPI engine without having to capture your own traffic.

> [!IMPORTANT]
> This is the file you need to run the engine! Your commands failed because they referenced `input.pcap` which doesn't exist. Use `test/test_dpi.pcap` instead, or copy it: `cp test/test_dpi.pcap input.pcap`

### What is Deep Packet Inspection (DPI)?

Normal firewalls look at packet **headers** (source IP, destination IP, ports). DPI goes deeper — it looks at the **payload** (the actual data inside the packet) to figure out things like:

- **TLS SNI** — When your browser connects to `https://youtube.com`, it sends a "Client Hello" message with the domain name (`youtube.com`) in plain text. DPI reads this.
- **HTTP Host** — Unencrypted HTTP requests contain a `Host: www.example.com` header. DPI reads this.
- **DNS Queries** — When your computer asks "what's the IP of youtube.com?", DPI can read that query.
- **QUIC** — Google's newer protocol (used by YouTube, Gmail). DPI can extract the domain from QUIC packets too.

---

## Project Structure

```
DPI_Engine_Java/
├── pom.xml                     ← Maven build config (like package.json for Java)
├── build.sh                    ← Quick compile script
├── README.md                   ← Project overview
├── PROJECT_DOCUMENTATION.md    ← Detailed technical docs
│
├── src/
│   ├── main/java/dpi/          ← 23 source files (the actual engine)
│   └── test/java/dpi/          ← 7 JUnit test files
│
├── test/
│   └── test_dpi.pcap           ← ★ Sample packet capture (77 packets)
│
└── out/                        ← Compiled .class files (after building)
```

---

## How the Engine Works — The Pipeline

```
 ┌──────────────┐
 │  PCAP File   │   ← Read packets from a .pcap file
 └──────┬───────┘
        │
        ▼
 ┌──────────────┐
 │ PCAP Reader  │   ← Parse the PCAP format, extract raw packet bytes
 └──────┬───────┘
        │
        ▼
 ┌──────────────┐
 │Load Balancers│   ← Hash the packet's 5-tuple, send to the right worker
 │ (LB0, LB1)  │      (ensures all packets from same connection go to same worker)
 └──────┬───────┘
        │
   ┌────┴─────┐
   ▼          ▼
┌──────┐  ┌──────┐
│ FP 0 │  │ FP 1 │  ← Fast Path Processors — the actual DPI happens here:
│ FP 2 │  │ FP 3 │     1. Parse Ethernet/IP/TCP/UDP headers
└──┬───┘  └──┬───┘     2. Extract SNI / Host / DNS domain
   │         │          3. Classify: "this is YouTube traffic"
   └────┬────┘          4. Check rules: "YouTube is blocked → DROP"
        │               5. Forward allowed packets
        ▼
 ┌──────────────┐
 │ PCAP Writer  │   ← Write allowed packets to output.pcap
 └──────────────┘
```

---

## Every Source File Explained

### Core Parsing

| File | What it does |
|------|-------------|
| [PacketParser.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/PacketParser.java) | Takes raw bytes → extracts Ethernet headers (MAC addresses), IP headers (source/dest IP), TCP/UDP headers (ports, flags). Supports both IPv4 and IPv6. |
| [SNIExtractor.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/SNIExtractor.java) | Looks inside the packet payload to find the domain name. Handles 4 protocols: TLS (SNI), HTTP (Host header), DNS (query domain), and QUIC. |
| [AppType.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/AppType.java) | Maps domain names to apps. E.g., `"youtube.com"` → `YOUTUBE`, `"fbcdn.net"` → `FACEBOOK`. Knows 22 apps. |

### Connection & Flow Management

| File | What it does |
|------|-------------|
| [FiveTuple.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/FiveTuple.java) | Identifies a network connection: `(sourceIP, destIP, sourcePort, destPort, protocol)`. Like a "connection ID". |
| [Connection.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/Connection.java) | Tracks the state of one connection: `NEW → ESTABLISHED → CLASSIFIED → BLOCKED/CLOSED`. |
| [ConnectionTracker.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/ConnectionTracker.java) | A flow table — stores all active connections. Each Fast Path worker has its own tracker. Uses LRU eviction (removes oldest connections when full). |

### Traffic Rules

| File | What it does |
|------|-------------|
| [RuleManager.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/RuleManager.java) | Thread-safe blocking rules. You can block by IP, app name, domain (with wildcards like `*.facebook.com`), or port. |
| [BlockingRules.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/BlockingRules.java) | Simpler version of rules used by the older single-threaded engine. |

### Multi-Threading

| File | What it does |
|------|-------------|
| [FastPathProcessor.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/FastPathProcessor.java) | A worker thread that does the actual DPI: parse packet → extract domain → classify app → check rules → forward or drop. |
| [LoadBalancerProcessor.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/LoadBalancerProcessor.java) | Distributes packets to Fast Path workers using consistent hashing (same connection always goes to same worker). |
| [FPManager.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/FPManager.java) | Creates and manages all Fast Path threads. |
| [LBManager.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/LBManager.java) | Creates and manages all Load Balancer threads. |
| [ThreadSafeQueue.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/ThreadSafeQueue.java) | A bounded blocking queue for passing packets between threads safely. |
| [PacketJob.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/PacketJob.java) | A data container — wraps a packet's raw bytes + metadata so it can be passed between threads. |

### I/O & Utilities

| File | What it does |
|------|-------------|
| [PcapReader.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/PcapReader.java) | Reads `.pcap` files (parses the file format). Also writes output `.pcap` files. |
| [GlobalConnectionTable.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/GlobalConnectionTable.java) | Aggregates statistics from all Fast Path workers into one summary. |
| [DPILogger.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/DPILogger.java) | Logging utility (wraps `java.util.logging`). |
| [Platform.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/Platform.java) | Byte-order utilities (big-endian vs little-endian conversion). |

### Engine Entry Points (3 versions)

| File | What it does |
|------|-------------|
| [ModularDPIEngine.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/ModularDPIEngine.java) | **★ The main one.** Multi-threaded, modular, production-quality. Uses all the components above. |
| [DPIEngine.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/DPIEngine.java) | Single-threaded version. Simpler but slower. Good for learning. |
| [DPIEngineMT.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/DPIEngineMT.java) | Multi-threaded but everything in one file (monolithic). Middle ground. |

### Simple Utilities

| File | What it does |
|------|-------------|
| [MainSimple.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/MainSimple.java) | Just reads a PCAP and extracts SNI/domains — no blocking, no output file. Good for exploration. |
| [PacketDumper.java](file:///Ubuntu/home/sayanjava/major%20projects/dpi/packet%20analyzer/DPI_Engine_Java/src/main/java/dpi/PacketDumper.java) | Just prints raw packet headers — no DPI at all. Good for debugging. |

---

## How to Build and Run

### Step 1: Build (compile the code)

```bash
# Inside WSL Ubuntu, in the project directory:
javac -d out src/main/java/dpi/*.java
```

This compiles all `.java` files and puts the `.class` files in the `out/` directory.

### Step 2: Run with the sample PCAP

```bash
# Copy the test file (so the README commands work as-is)
cp test/test_dpi.pcap input.pcap

# Run the main engine (blocks YouTube traffic)
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-app YouTube --lbs 2 --fps 2
```

Or reference the test file directly:
```bash
java -cp out dpi.ModularDPIEngine test/test_dpi.pcap output.pcap --block-app YouTube --lbs 2 --fps 2
```

### Other things you can try

```bash
# Just see what domains are in the PCAP (simplest way to explore)
java -cp out dpi.MainSimple input.pcap

# Dump raw packet headers
java -cp out dpi.PacketDumper input.pcap

# Block Facebook instead
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-app Facebook

# Block a specific IP
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-ip 192.168.1.100

# Block a domain with wildcard
java -cp out dpi.ModularDPIEngine input.pcap output.pcap --block-domain "*.youtube.com"
```

---

## What Happened in Your Terminal (Explained)

```
Error: Could not open file: input.pcap - input.pcap (No such file or directory)
```

The engine tried to open `input.pcap` but that file didn't exist. The project ships with the sample file at `test/test_dpi.pcap`, not `input.pcap`. Since no packets were read, all statistics were zero.

**Fix:** `cp test/test_dpi.pcap input.pcap` then re-run.

---

## Summary

| Question | Answer |
|----------|--------|
| What is this project? | A network traffic analyzer that inspects packets and identifies which app generated them |
| What is `test_dpi.pcap`? | A sample file with 77 recorded network packets, used for testing |
| Where is it? | `test/test_dpi.pcap` (inside the `test/` folder) |
| Why was everything zero? | Because `input.pcap` didn't exist — no packets were read |
| How to fix? | Copy the test file: `cp test/test_dpi.pcap input.pcap` |
