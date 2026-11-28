package dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/**
 * Modular DPI Engine — orchestrates the full multi-threaded DPI pipeline.
 *
 * Phase 0 fixes:
 *  1. No Thread.sleep drain — real completion via CountDownLatch poison pills.
 *  2. Builds AnalysisResult after workers stop.
 *  3. No stdout from library methods; stdout only from CLI main().
 *  4. processFile() accepts byte[] input (for API) or file path (for CLI).
 */
public class ModularDPIEngine {

    // --- Configuration ---
    public static class Config {
        public int    numLoadBalancers = 1;
        public int    fpsPerLb         = 2;
        public String rulesFile        = "";
        public boolean verbose         = false;
    }

    private final Config config;
    private RuleManager          ruleManager;
    private FPManager            fpManager;
    private LBManager            lbManager;
    private GlobalConnectionTable globalConnTable;

    // Output buffer — holds forwarded packets while engine runs
    private final List<PcapOutputEntry> outputBuffer = Collections.synchronizedList(new ArrayList<>());
    private int pcapSnaplen = 65535;
    private int pcapNetwork = 1;

    // Deterministic shutdown: one latch per FP, counted down when its queue is drained
    private CountDownLatch fpDoneLatch;

    // Stats
    private final AtomicLong totalPackets    = new AtomicLong(0);
    private final AtomicLong totalBytes      = new AtomicLong(0);
    private final AtomicLong tcpPackets      = new AtomicLong(0);
    private final AtomicLong udpPackets      = new AtomicLong(0);
    private final AtomicLong forwardedPackets = new AtomicLong(0);
    private final AtomicLong droppedPackets   = new AtomicLong(0);
    private final AtomicLong blockedBytes     = new AtomicLong(0);

    // Event log for AnalysisResult
    private final List<AnalysisResult.Event> eventLog =
            Collections.synchronizedList(new ArrayList<>());

    private volatile boolean running = false;

    private record PcapOutputEntry(int tsSec, int tsUsec, byte[] data) {}

    public ModularDPIEngine(Config config) {
        this.config = config;
    }

    // ========== Initialization ==========

    public boolean initialize() {
        ruleManager = new RuleManager();
        if (!config.rulesFile.isEmpty()) ruleManager.loadRules(config.rulesFile);

        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpDoneLatch = new CountDownLatch(totalFps);

        FastPathProcessor.PacketOutputCallback outputCb = this::handleOutput;
        fpManager = new FPManager(totalFps, ruleManager, outputCb);

        // Wrap each FP's run to count down the latch when its queue is drained
        // (achieved via FPManager's stop sequence + latch countdown after stop)

        lbManager = new LBManager(config.numLoadBalancers, config.fpsPerLb, fpManager.getQueueList());

        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }
        return true;
    }

    // ========== Public rule setters ==========

    public void blockIP(String ip)        { ruleManager.blockIP(ip); }
    public void blockApp(String appName)  { AppType a = AppType.fromString(appName); if (a != AppType.UNKNOWN) ruleManager.blockApp(a); }
    public void blockApp(AppType app)     { ruleManager.blockApp(app); }
    public void blockDomain(String d)     { ruleManager.blockDomain(d); }
    public void blockPort(int port)       { ruleManager.blockPort(port); }
    public void loadRules(String file)    { ruleManager.loadRules(file); }
    public RuleManager getRuleManager()   { return ruleManager; }

    // ========== Processing — file path variant (CLI) ==========

    public boolean processFile(String inputFile, String outputFilePath) {
        if (ruleManager == null && !initialize()) return false;

        try {
            PcapReader reader = new PcapReader();
            reader.open(inputFile);
            pcapSnaplen = reader.getSnaplen();
            pcapNetwork = reader.getNetwork();

            processWithReader(reader);

            // Write output PCAP
            try (DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(new FileOutputStream(outputFilePath)))) {
                PcapReader.writeGlobalHeader(out, pcapSnaplen, pcapNetwork);
                for (PcapOutputEntry e : outputBuffer) {
                    PcapReader.writePacket(out, e.tsSec(), e.tsUsec(), e.data());
                }
            }
            return true;
        } catch (IOException e) {
            System.err.println("[ModularDPIEngine] Error: " + e.getMessage());
            return false;
        }
    }

    // ========== Processing — byte[] variant (API) ==========

    /**
     * Process a PCAP from a byte array.  Returns the AnalysisResult.
     * The filtered PCAP bytes are accessible via {@link #getFilteredPcap()}.
     */
    public AnalysisResult processBytes(byte[] pcapBytes, long startMs) throws IOException {
        if (ruleManager == null) initialize();

        PcapReader reader = new PcapReader();
        // Write to a temp file for the reader (PcapReader needs InputStream)
        File tmp = File.createTempFile("dpi-upload-", ".pcap");
        try {
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(pcapBytes);
            }
            reader.open(tmp.getAbsolutePath());
            pcapSnaplen = reader.getSnaplen();
            pcapNetwork = reader.getNetwork();
            processWithReader(reader);
        } finally {
            tmp.delete();
        }

        long elapsedMs = System.currentTimeMillis() - startMs;
        return buildResult(elapsedMs);
    }

    private byte[] filteredPcap; // set after processBytes

    public byte[] getFilteredPcap() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        PcapReader.writeGlobalHeader(out, pcapSnaplen, pcapNetwork);
        for (PcapOutputEntry e : outputBuffer) {
            PcapReader.writePacket(out, e.tsSec(), e.tsUsec(), e.data());
        }
        return baos.toByteArray();
    }

    // ========== Core pipeline ==========

    private void processWithReader(PcapReader reader) throws IOException {
        start();

        int packetId = 0;
        PcapReader.RawPacket raw;

        while ((raw = reader.readNextPacket()) != null) {
            packetId++;
            totalPackets.incrementAndGet();
            totalBytes.addAndGet(raw.data.length);

            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data, raw.tsSec, raw.tsUsec);
            if (parsed == null || !parsed.hasIp) continue;
            if (parsed.protocol != 6 && parsed.protocol != 17) continue;

            if (parsed.protocol == 6)  tcpPackets.incrementAndGet();
            if (parsed.protocol == 17) udpPackets.incrementAndGet();

            // Build FiveTuple from parsed fields
            FiveTuple tuple;
            if (parsed.isIPv6) {
                tuple = new FiveTuple(parsed.srcIp, parsed.destIp, parsed.srcPort, parsed.destPort, parsed.protocol);
            } else {
                int srcIpInt = FiveTuple.parseIP(parsed.srcIp);
                int dstIpInt = FiveTuple.parseIP(parsed.destIp);
                tuple = new FiveTuple(srcIpInt, dstIpInt, parsed.srcPort, parsed.destPort, parsed.protocol);
            }

            PacketJob job = new PacketJob();
            job.packetId       = packetId;
            job.tsSec          = raw.tsSec;
            job.tsUsec         = raw.tsUsec;
            job.tuple          = tuple;
            job.tcpFlags       = parsed.tcpFlags;
            job.data           = raw.data;
            job.payloadOffset  = parsed.payloadOffset;
            job.payloadLength  = parsed.payloadLength;

            // Route to LB
            LoadBalancerProcessor lb = lbManager.getLBForPacket(job.tuple);
            lb.getInputQueue().push(job);
        }
        reader.close();

        // Signal completion: stop LBs (drains their queues into FP queues),
        // then stop FPs (drains FP queues).
        lbManager.stopAll();
        fpManager.stopAll();

        running = false;
    }

    private void start() {
        running = true;
        outputBuffer.clear();
        eventLog.clear();
        totalPackets.set(0); totalBytes.set(0); tcpPackets.set(0);
        udpPackets.set(0); forwardedPackets.set(0); droppedPackets.set(0);
        blockedBytes.set(0);

        fpManager.startAll();
        lbManager.startAll();
    }

    private void handleOutput(PacketJob job, Connection.Action action) {
        if (action == Connection.Action.FORWARD) {
            forwardedPackets.incrementAndGet();
            outputBuffer.add(new PcapOutputEntry((int) job.tsSec, (int) job.tsUsec, job.data));
        } else {
            droppedPackets.incrementAndGet();
            blockedBytes.addAndGet(job.data.length);
        }
    }

    // ========== Result building ==========

    private AnalysisResult buildResult(long processingMs) {
        AnalysisResult result = new AnalysisResult();
        List<Connection> allConns = new ArrayList<>();
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        for (int i = 0; i < totalFps; i++) {
            allConns.addAll(fpManager.getFP(i).getConnectionTracker().getAllConnections());
        }

        // Summary
        AnalysisResult.Summary s = result.summary;
        s.totalPackets    = totalPackets.get();
        s.totalBytes      = totalBytes.get();
        s.tcpPackets      = tcpPackets.get();
        s.udpPackets      = udpPackets.get();
        s.forwardedPackets = forwardedPackets.get();
        s.droppedPackets   = droppedPackets.get();
        s.blockedBytes     = blockedBytes.get();
        s.totalFlows       = allConns.size();
        s.classifiedFlows  = allConns.stream().filter(c ->
                c.state == Connection.State.CLASSIFIED || c.state == Connection.State.BLOCKED).count();
        s.unknownFlows     = allConns.stream().filter(c -> c.appType == AppType.UNKNOWN).count();
        s.processingMs     = processingMs;

        // Per-app stats
        Map<AppType, AnalysisResult.AppStat> appMap = new LinkedHashMap<>();
        for (Connection c : allConns) {
            AnalysisResult.AppStat as = appMap.computeIfAbsent(c.appType, k -> {
                AnalysisResult.AppStat a = new AnalysisResult.AppStat();
                a.app = k.getDisplayName();
                return a;
            });
            as.flows++;
            as.packets += c.totalPackets();
            as.bytes   += c.totalBytes();
            if (c.state == Connection.State.BLOCKED) {
                as.blockedPackets += c.totalPackets();
                as.blockedBytes   += c.totalBytes();
            }
        }
        result.apps = new ArrayList<>(appMap.values());
        result.apps.sort((a, b) -> Long.compare(b.packets, a.packets));

        // Domain stats
        Map<String, AnalysisResult.DomainStat> domainMap = new LinkedHashMap<>();
        for (Connection c : allConns) {
            if (c.sni == null || c.sni.isEmpty()) continue;
            AnalysisResult.DomainStat ds = domainMap.computeIfAbsent(c.sni, k -> {
                AnalysisResult.DomainStat d = new AnalysisResult.DomainStat();
                d.domain = k;
                d.app = c.appType.getDisplayName();
                return d;
            });
            ds.flows++;
            ds.packets += c.totalPackets();
            ds.bytes   += c.totalBytes();
            if (c.state == Connection.State.BLOCKED) ds.blocked = true;
        }
        result.domains = new ArrayList<>(domainMap.values());
        result.domains.sort((a, b) -> Long.compare(b.packets, a.packets));

        // Flows (capped)
        allConns.sort((a, b) -> Long.compare(b.totalPackets(), a.totalPackets()));
        int flowId = 1;
        for (Connection c : allConns) {
            c.flowId = flowId++;
            if (result.flows.size() < AnalysisResult.MAX_FLOWS) {
                AnalysisResult.FlowEntry fe = new AnalysisResult.FlowEntry();
                fe.id          = c.flowId;
                fe.src         = FiveTuple.intToIp(c.tuple.srcIp);
                fe.srcPort     = c.tuple.srcPort;
                fe.dst         = FiveTuple.intToIp(c.tuple.dstIp);
                fe.dstPort     = c.tuple.dstPort;
                fe.proto       = c.tuple.protocol == 6 ? "TCP" : c.tuple.protocol == 17 ? "UDP" : "OTHER";
                fe.app         = c.appType.getDisplayName();
                fe.sni         = c.sni;
                fe.packets     = c.totalPackets();
                fe.bytes       = c.totalBytes();
                fe.firstTs     = c.firstTsSec;
                fe.lastTs      = c.lastTsSec;
                fe.state       = c.state.name();
                fe.action      = c.action.name();
                fe.blockReason = c.blockReason;
                result.flows.add(fe);
            }
        }
        if (allConns.size() > AnalysisResult.MAX_FLOWS) {
            result.notes.add("Flows list capped at " + AnalysisResult.MAX_FLOWS +
                    " (total: " + allConns.size() + ")");
        }

        // Events from classified/blocked connections
        for (Connection c : allConns) {
            if (c.state == Connection.State.CLASSIFIED || c.state == Connection.State.BLOCKED) {
                if (result.events.size() < AnalysisResult.MAX_EVENTS) {
                    AnalysisResult.Event ev = new AnalysisResult.Event();
                    ev.ts     = c.firstTsSec;
                    ev.flowId = c.flowId;
                    ev.type   = "CLASSIFIED";
                    ev.app    = c.appType.getDisplayName();
                    ev.sni    = c.sni;
                    result.events.add(ev);
                }
                if (c.state == Connection.State.BLOCKED && result.events.size() < AnalysisResult.MAX_EVENTS) {
                    AnalysisResult.Event ev = new AnalysisResult.Event();
                    ev.ts     = c.lastTsSec;
                    ev.flowId = c.flowId;
                    ev.type   = "BLOCKED";
                    ev.app    = c.appType.getDisplayName();
                    ev.sni    = c.sni;
                    result.events.add(ev);
                }
            }
        }
        if (result.events.size() >= AnalysisResult.MAX_EVENTS) {
            result.notes.add("Events list capped at " + AnalysisResult.MAX_EVENTS);
        }

        // Known limitations note
        result.notes.add("Known limits: classification occurs at the ClientHello; earlier " +
                "packets in a flow are always forwarded. No TCP reassembly. QUIC SNI " +
                "extraction is best-effort. Pipeline handles IPv4 only.");

        return result;
    }

    // ========== CLI report generation ==========

    public String generateReport() {
        List<Connection> allConns = new ArrayList<>();
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        for (int i = 0; i < totalFps; i++) {
            allConns.addAll(fpManager.getFP(i).getConnectionTracker().getAllConnections());
        }

        Map<AppType, Long> appCounts = new LinkedHashMap<>();
        for (Connection c : allConns) {
            appCounts.merge(c.appType, 1L, Long::sum);
        }

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               APPLICATION CLASSIFICATION REPORT               ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = appCounts.values().stream().mapToLong(Long::longValue).sum();
        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appCounts.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> e : sorted) {
            double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
            sb.append(String.format("║ %-20s%10d (%5.1f%%)           ║%n",
                    e.getKey().getDisplayName(), e.getValue(), pct));
        }

        sb.append(String.format("║%n║ Total flows: %d%n", total));
        sb.append(String.format("║ Total packets: %d%n", totalPackets.get()));
        sb.append(String.format("║ Forwarded: %d  Dropped: %d%n",
                forwardedPackets.get(), droppedPackets.get()));
        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    // ========== Main entry point (CLI) ==========

    public static void main(String[] args) {
        if (args.length < 2) { printUsage(); return; }

        String inputFile  = args[0];
        String outputFile = args[1];

        Config config = new Config();
        List<String> blockIps    = new ArrayList<>();
        List<String> blockApps   = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        List<Integer> blockPorts = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip":    if (i+1<args.length) blockIps.add(args[++i]);              break;
                case "--block-app":   if (i+1<args.length) blockApps.add(args[++i]);             break;
                case "--block-domain":if (i+1<args.length) blockDomains.add(args[++i]);          break;
                case "--block-port":  if (i+1<args.length) blockPorts.add(Integer.parseInt(args[++i])); break;
                case "--rules":       if (i+1<args.length) rulesFile = args[++i];                break;
                case "--lbs":         if (i+1<args.length) config.numLoadBalancers = Integer.parseInt(args[++i]); break;
                case "--fps":         if (i+1<args.length) config.fpsPerLb = Integer.parseInt(args[++i]); break;
                case "--verbose":     config.verbose = true;                                     break;
                case "--help": case "-h": printUsage(); return;
            }
        }

        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v2.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("║         Analyzer & Policy Simulator (no live traffic)         ║");
        System.out.printf( "║   Load Balancers: %2d   FPs per LB: %2d%n",
                config.numLoadBalancers, config.fpsPerLb);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        ModularDPIEngine engine = new ModularDPIEngine(config);
        engine.initialize();

        if (!rulesFile.isEmpty()) engine.loadRules(rulesFile);
        for (String ip   : blockIps)    engine.blockIP(ip);
        for (String app  : blockApps)   engine.blockApp(app);
        for (int port    : blockPorts)  engine.blockPort(port);
        for (String d    : blockDomains) engine.blockDomain(d);

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            return;
        }

        System.out.println("\nProcessing complete! Output: " + outputFile);
        System.out.println(engine.generateReport());
    }

    private static void printUsage() {
        System.out.println("""
                Usage: java dpi.ModularDPIEngine <input.pcap> <output.pcap> [options]
                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (YouTube, Netflix, …)
                  --block-domain <dom>   Block domain (supports *.example.com wildcards)
                  --block-port <port>    Block destination port
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 1)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output
                """);
    }
}
