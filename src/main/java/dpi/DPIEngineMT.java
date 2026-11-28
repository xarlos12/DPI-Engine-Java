package dpi;

import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Multi-Threaded DPI Engine.
 * Port of dpi_mt.cpp from C++.
 *
 * Architecture: Reader -> LB threads -> FP threads -> Output Writer
 *
 * - Load Balancers receive packets and hash-distribute them to Fast Paths
 * - Fast Paths do the actual DPI (flow tracking, classification, blocking)
 * - Output Writer collects forwarded packets and writes them to PCAP
 *
 * Usage: java dpi.DPIEngineMT <input.pcap> <output.pcap> [options]
 * --block-ip <ip> Block source IP
 * --block-app <app> Block application
 * --block-domain <dom> Block domain (substring match)
 * --lbs <n> Number of load balancer threads (default: 2)
 * --fps <n> FP threads per LB (default: 2)
 */
public class DPIEngineMT {

    // =========================================================================
    // Packet (self-contained, no pointers)
    // =========================================================================
    static class Packet {
        int id;
        int tsSec;
        int tsUsec;
        FiveTuple tuple;
        byte[] data;
        int tcpFlags;
        int payloadOffset;
        int payloadLength;
        boolean hasTcp;
    }

    // =========================================================================
    // Flow Entry
    // =========================================================================
    static class FlowEntry {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
        boolean classified = false;
    }

    // =========================================================================
    // Statistics (thread-safe via atomics and synchronized)
    // =========================================================================
    static class Stats {
        final AtomicLong totalPackets = new AtomicLong();
        final AtomicLong totalBytes = new AtomicLong();
        final AtomicLong forwarded = new AtomicLong();
        final AtomicLong dropped = new AtomicLong();
        final AtomicLong tcpPackets = new AtomicLong();
        final AtomicLong udpPackets = new AtomicLong();

        // Per-app stats (protected by synchronized)
        final Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        final Map<String, AppType> detectedSnis = new LinkedHashMap<>();

        synchronized void recordApp(AppType app, String sni) {
            appCounts.merge(app, 1L, Long::sum);
            if (sni != null && !sni.isEmpty()) {
                detectedSnis.put(sni, app);
            }
        }
    }

    // =========================================================================
    // Fast Path Processor
    // =========================================================================
    static class FastPath implements Runnable {
        final int id;
        final BlockingRules rules;
        final Stats stats;
        final BlockingQueue<Packet> inputQueue;
        final BlockingQueue<Packet> outputQueue;
        final Map<FiveTuple, FlowEntry> flows = new HashMap<>();
        final AtomicLong processed = new AtomicLong();
        volatile boolean running = true;

        FastPath(int id, BlockingRules rules, Stats stats, BlockingQueue<Packet> outputQueue) {
            this.id = id;
            this.rules = rules;
            this.stats = stats;
            this.outputQueue = outputQueue;
            this.inputQueue = new LinkedBlockingQueue<>(10000);
        }

        @Override
        public void run() {
            while (running) {
                try {
                    Packet pkt = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                    if (pkt == null)
                        continue;

                    processed.incrementAndGet();

                    // Get or create flow
                    FlowEntry flow = flows.get(pkt.tuple);
                    if (flow == null) {
                        flow = new FlowEntry();
                        flow.tuple = pkt.tuple;
                        flows.put(pkt.tuple, flow);
                    }
                    flow.packets++;
                    flow.bytes += pkt.data.length;

                    // Classify if not done
                    if (!flow.classified) {
                        classifyFlow(pkt, flow);
                    }

                    // Check blocking
                    if (!flow.blocked) {
                        flow.blocked = rules.isBlocked(pkt.tuple.srcIp, pkt.tuple.dstPort, flow.appType, flow.sni);
                    }

                    // Record stats
                    stats.recordApp(flow.appType, flow.sni);

                    // Forward or drop
                    if (flow.blocked) {
                        stats.dropped.incrementAndGet();
                    } else {
                        stats.forwarded.incrementAndGet();
                        outputQueue.put(pkt);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        private void classifyFlow(Packet pkt, FlowEntry flow) {
            // TLS SNI for HTTPS
            if (pkt.tuple.dstPort == 443 && pkt.payloadLength > 5) {
                Optional<String> sni = SNIExtractor.extractSNI(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (sni.isPresent()) {
                    flow.sni = sni.get();
                    flow.appType = AppType.sniToAppType(sni.get());
                    flow.classified = true;
                    return;
                }
            }

            // HTTP Host
            if (pkt.tuple.dstPort == 80 && pkt.payloadLength > 10) {
                Optional<String> host = SNIExtractor.extractHTTPHost(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (host.isPresent()) {
                    flow.sni = host.get();
                    flow.appType = AppType.sniToAppType(host.get());
                    flow.classified = true;
                    return;
                }
            }

            // DNS
            if (pkt.tuple.dstPort == 53 || pkt.tuple.srcPort == 53) {
                flow.appType = AppType.DNS;
                flow.classified = true;
                return;
            }

            // Port-based fallback (don't mark as classified — might get SNI later)
            if (pkt.tuple.dstPort == 443) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.tuple.dstPort == 80) {
                flow.appType = AppType.HTTP;
            }
        }

        void stop() {
            running = false;
        }
    }

    // =========================================================================
    // Load Balancer
    // =========================================================================
    static class LoadBalancer implements Runnable {
        final int id;
        final FastPath[] fps;
        final BlockingQueue<Packet> inputQueue;
        final AtomicLong dispatched = new AtomicLong();
        volatile boolean running = true;

        LoadBalancer(int id, FastPath[] fps) {
            this.id = id;
            this.fps = fps;
            this.inputQueue = new LinkedBlockingQueue<>(10000);
        }

        @Override
        public void run() {
            while (running) {
                try {
                    Packet pkt = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                    if (pkt == null)
                        continue;

                    // Hash to select FP
                    int fpIdx = Math.abs(pkt.tuple.hashCode()) % fps.length;
                    fps[fpIdx].inputQueue.put(pkt);
                    dispatched.incrementAndGet();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        void stop() {
            running = false;
        }
    }

    // =========================================================================
    // Main
    // =========================================================================
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            return;
        }

        String inputFile = args[0];
        String outputFile = args[1];

        int numLBs = 2;
        int fpsPerLB = 2;
        BlockingRules rules = new BlockingRules();

        // Parse options
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip":
                    if (i + 1 < args.length)
                        rules.blockIP(args[++i]);
                    break;
                case "--block-app":
                    if (i + 1 < args.length)
                        rules.blockApp(args[++i]);
                    break;
                case "--block-domain":
                    if (i + 1 < args.length)
                        rules.blockDomain(args[++i]);
                    break;
                case "--block-port":
                    if (i + 1 < args.length)
                        rules.blockPort(Integer.parseInt(args[++i]));
                    break;
                case "--lbs":
                    if (i + 1 < args.length)
                        numLBs = Integer.parseInt(args[++i]);
                    break;
                case "--fps":
                    if (i + 1 < args.length)
                        fpsPerLB = Integer.parseInt(args[++i]);
                    break;
            }
        }

        int totalFPs = numLBs * fpsPerLB;
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║            DPI ENGINE v2.0 (Multi-threaded / Java)            ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d     ║%n",
                numLBs, fpsPerLB, totalFPs);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();

        // Open input PCAP
        PcapReader reader = new PcapReader();
        try {
            if (!reader.open(inputFile))
                return;
        } catch (IOException e) {
            System.err.println("Cannot open input file: " + e.getMessage());
            return;
        }

        // Open output PCAP
        DataOutputStream output;
        try {
            output = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(outputFile)));
            reader.writeMatchingGlobalHeader(output);
        } catch (IOException e) {
            System.err.println("Cannot open output file: " + e.getMessage());
            reader.close();
            return;
        }

        Stats stats = new Stats();
        BlockingQueue<Packet> outputQueue = new LinkedBlockingQueue<>(10000);

        // Create Fast Paths
        FastPath[] allFPs = new FastPath[totalFPs];
        for (int i = 0; i < totalFPs; i++) {
            allFPs[i] = new FastPath(i, rules, stats, outputQueue);
        }

        // Create Load Balancers, each managing a subset of FPs
        LoadBalancer[] lbs = new LoadBalancer[numLBs];
        for (int lb = 0; lb < numLBs; lb++) {
            FastPath[] lbFPs = new FastPath[fpsPerLB];
            int start = lb * fpsPerLB;
            for (int i = 0; i < fpsPerLB; i++) {
                lbFPs[i] = allFPs[start + i];
            }
            lbs[lb] = new LoadBalancer(lb, lbFPs);
        }

        // Start all threads
        Thread[] fpThreads = new Thread[totalFPs];
        for (int i = 0; i < totalFPs; i++) {
            fpThreads[i] = new Thread(allFPs[i], "FP-" + i);
            fpThreads[i].start();
        }
        Thread[] lbThreads = new Thread[numLBs];
        for (int i = 0; i < numLBs; i++) {
            lbThreads[i] = new Thread(lbs[i], "LB-" + i);
            lbThreads[i].start();
        }

        // Output writer thread
        AtomicBoolean outputRunning = new AtomicBoolean(true);
        Thread outputThread = new Thread(() -> {
            while (outputRunning.get() || !outputQueue.isEmpty()) {
                try {
                    Packet pkt = outputQueue.poll(50, TimeUnit.MILLISECONDS);
                    if (pkt == null)
                        continue;
                    PcapReader.writePacket(output, pkt.tsSec, pkt.tsUsec, pkt.data);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (IOException e) {
                    System.err.println("Error writing output: " + e.getMessage());
                }
            }
        }, "OutputWriter");
        outputThread.start();

        // Read and dispatch packets
        System.out.println("[Reader] Processing packets...");
        int pktId = 0;

        PcapReader.RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data, raw.tsSec, raw.tsUsec);
            if (parsed == null)
                continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp))
                continue;

            Packet pkt = new Packet();
            pkt.id = pktId++;
            pkt.tsSec = raw.tsSec;
            pkt.tsUsec = raw.tsUsec;
            pkt.tcpFlags = parsed.tcpFlags;
            pkt.data = raw.data;
            pkt.hasTcp = parsed.hasTcp;

            // Parse 5-tuple
            pkt.tuple = new FiveTuple();
            pkt.tuple.srcIp = FiveTuple.parseIP(parsed.srcIp);
            pkt.tuple.dstIp = FiveTuple.parseIP(parsed.destIp);
            pkt.tuple.srcPort = parsed.srcPort;
            pkt.tuple.dstPort = parsed.destPort;
            pkt.tuple.protocol = parsed.protocol;

            // Calculate payload offset
            pkt.payloadOffset = 14; // Ethernet
            if (pkt.data.length > 14) {
                int ipIhl = pkt.data[14] & 0x0F;
                pkt.payloadOffset += ipIhl * 4;

                if (parsed.hasTcp && pkt.payloadOffset + 12 < pkt.data.length) {
                    int tcpOff = (pkt.data[pkt.payloadOffset + 12] & 0xFF) >> 4;
                    pkt.payloadOffset += tcpOff * 4;
                } else if (parsed.hasUdp) {
                    pkt.payloadOffset += 8;
                }

                if (pkt.payloadOffset < pkt.data.length) {
                    pkt.payloadLength = pkt.data.length - pkt.payloadOffset;
                } else {
                    pkt.payloadLength = 0;
                }
            }

            // Update stats
            stats.totalPackets.incrementAndGet();
            stats.totalBytes.addAndGet(pkt.data.length);
            if (parsed.hasTcp)
                stats.tcpPackets.incrementAndGet();
            else if (parsed.hasUdp)
                stats.udpPackets.incrementAndGet();

            // Dispatch to LB (hash-based)
            int lbIdx = Math.abs(pkt.tuple.hashCode()) % lbs.length;
            try {
                lbs[lbIdx].inputQueue.put(pkt);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        System.out.println("[Reader] Done reading " + pktId + " packets");
        reader.close();

        // Wait for queues to drain
        try {
            Thread.sleep(500);
        } catch (InterruptedException ignored) {
        }

        // Stop all threads
        for (LoadBalancer lb : lbs)
            lb.stop();
        for (FastPath fp : allFPs)
            fp.stop();
        for (Thread t : lbThreads) {
            try {
                t.join(2000);
            } catch (InterruptedException ignored) {
            }
        }
        for (Thread t : fpThreads) {
            try {
                t.join(2000);
            } catch (InterruptedException ignored) {
            }
        }

        outputRunning.set(false);
        try {
            outputThread.join(2000);
        } catch (InterruptedException ignored) {
        }
        try {
            output.close();
        } catch (IOException ignored) {
        }

        // Print report
        printReport(stats, lbs, allFPs);
        System.out.println("\nOutput written to: " + outputFile);
    }

    // =========================================================================
    // Report
    // =========================================================================
    private static void printReport(Stats stats, LoadBalancer[] lbs, FastPath[] fps) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %12d                           ║%n", stats.totalPackets.get());
        System.out.printf("║ Total Bytes:        %12d                           ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:        %12d                           ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:        %12d                           ║%n", stats.udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:          %12d                           ║%n", stats.forwarded.get());
        System.out.printf("║ Dropped:            %12d                           ║%n", stats.dropped.get());

        // Thread stats
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                            ║");
        for (int i = 0; i < lbs.length; i++) {
            System.out.printf("║   LB%d dispatched:   %12d                           ║%n",
                    i, lbs[i].dispatched.get());
        }
        for (int i = 0; i < fps.length; i++) {
            System.out.printf("║   FP%d processed:    %12d                           ║%n",
                    i, fps[i].processed.get());
        }

        // App distribution
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                      ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        synchronized (stats) {
            List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(stats.appCounts.entrySet());
            sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            long total = stats.totalPackets.get();
            for (Map.Entry<AppType, Long> entry : sorted) {
                double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0;
                int barLen = (int) (pct / 5);
                String bar = "#".repeat(barLen);
                System.out.printf("║ %-15s%8d %5.1f%% %-20s  ║%n",
                        entry.getKey().getDisplayName(), entry.getValue(), pct, bar);
            }
        }

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        // Detected SNIs
        synchronized (stats) {
            if (!stats.detectedSnis.isEmpty()) {
                System.out.println("\n[Detected Domains/SNIs]");
                for (Map.Entry<String, AppType> entry : stats.detectedSnis.entrySet()) {
                    System.out.println("  - " + entry.getKey() + " -> " + entry.getValue());
                }
            }
        }
    }

    private static void printUsage() {
        System.out.println("""

                DPI Engine v2.0 - Multi-threaded Deep Packet Inspection (Java Port)
                ====================================================================

                Usage: java dpi.DPIEngineMT <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring match)
                  --block-port <port>    Block destination port number
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)

                Example:
                  java dpi.DPIEngineMT capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }
}
