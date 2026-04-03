package dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Modular DPI Engine — orchestrates the full multi-threaded DPI pipeline.
 * 
 * Port of dpi_engine.h/.cpp
 * 
 * Architecture:
 * Reader Thread → LB Threads → FP Threads → Output Writer
 * 
 * Uses modular components: RuleManager, FPManager, LBManager,
 * GlobalConnectionTable — unlike the monolithic DPIEngineMT.java.
 */
public class ModularDPIEngine {

    // --- Configuration ---
    public static class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;
    private RuleManager ruleManager;
    private FPManager fpManager;
    private LBManager lbManager;
    private GlobalConnectionTable globalConnTable;

    // Output
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10000);
    private DataOutputStream outputFile;
    private final Object outputMutex = new Object();
    private Thread outputThread;
    private Thread readerThread;

    // Stats
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicLong tcpPackets = new AtomicLong(0);
    private final AtomicLong udpPackets = new AtomicLong(0);
    private final AtomicLong forwardedPackets = new AtomicLong(0);
    private final AtomicLong droppedPackets = new AtomicLong(0);

    // Control
    private volatile boolean running = false;
    private volatile boolean processingComplete = false;

    public ModularDPIEngine(Config config) {
        this.config = config;
        int totalFps = config.numLoadBalancers * config.fpsPerLb;

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Configuration:                                                ║%n");
        System.out.printf("║   Load Balancers:    %3d                                       ║%n",
                config.numLoadBalancers);
        System.out.printf("║   FPs per LB:        %3d                                       ║%n", config.fpsPerLb);
        System.out.printf("║   Total FP threads:  %3d                                       ║%n", totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    // ========== Initialization ==========

    public boolean initialize() {
        // Create rule manager
        ruleManager = new RuleManager();

        // Load rules if specified
        if (!config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }

        // Output callback
        FastPathProcessor.PacketOutputCallback outputCb = this::handleOutput;

        // Create FP manager
        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpManager = new FPManager(totalFps, ruleManager, outputCb);

        // Create LB manager
        lbManager = new LBManager(config.numLoadBalancers, config.fpsPerLb, fpManager.getQueueList());

        // Create global connection table
        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        System.out.println("[ModularDPIEngine] Initialized successfully");
        return true;
    }

    // ========== Lifecycle ==========

    private void start() {
        if (running)
            return;
        running = true;
        processingComplete = false;

        // Start output thread
        outputThread = new Thread(this::outputThreadFunc, "OutputWriter");
        outputThread.start();

        // Start FP threads
        fpManager.startAll();

        // Start LB threads
        lbManager.startAll();

        System.out.println("[ModularDPIEngine] All threads started");
    }

    private void stop() {
        if (!running)
            return;
        running = false;

        // Stop LBs first
        if (lbManager != null)
            lbManager.stopAll();

        // Stop FPs
        if (fpManager != null)
            fpManager.stopAll();

        // Stop output thread
        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join(5000);
            } catch (InterruptedException ignored) {
            }
        }

        System.out.println("[ModularDPIEngine] All threads stopped");
    }

    private void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException ignored) {
            }
        }
        // Wait for queues to drain
        try {
            Thread.sleep(500);
        } catch (InterruptedException ignored) {
        }
        processingComplete = true;
    }

    // ========== Processing ==========

    public boolean processFile(String inputFile, String outputFilePath) {
        System.out.println("\n[ModularDPIEngine] Processing: " + inputFile);
        System.out.println("[ModularDPIEngine] Output to:  " + outputFilePath + "\n");

        // Initialize if needed
        if (ruleManager == null) {
            if (!initialize())
                return false;
        }

        // Open output file
        try {
            outputFile = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(outputFilePath)));
        } catch (IOException e) {
            System.err.println("[ModularDPIEngine] Error: Cannot open output file: " + e.getMessage());
            return false;
        }

        // Start threads
        start();

        // Start reader thread
        readerThread = new Thread(() -> readerThreadFunc(inputFile), "Reader");
        readerThread.start();

        // Wait for completion
        waitForCompletion();

        // Wait for final packets
        try {
            Thread.sleep(200);
        } catch (InterruptedException ignored) {
        }

        // Stop all threads
        stop();

        // Close output file
        try {
            if (outputFile != null)
                outputFile.close();
        } catch (IOException ignored) {
        }

        // Print reports
        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());

        return true;
    }

    // ========== Reader Thread ==========

    private void readerThreadFunc(String inputFile) {
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) {
            System.err.println("[Reader] Error: Cannot open input file");
            return;
        }

        // Write PCAP header to output
        writeOutputHeader(reader);

        int packetId = 0;
        System.out.println("[Reader] Starting packet processing...");

        PcapReader.RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data);
            if (parsed == null)
                continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp))
                continue;

            // Create packet job
            PacketJob job = createPacketJob(raw, parsed, packetId++);

            // Update global stats
            totalPackets.incrementAndGet();
            totalBytes.addAndGet(raw.data.length);
            if (parsed.hasTcp)
                tcpPackets.incrementAndGet();
            else if (parsed.hasUdp)
                udpPackets.incrementAndGet();

            // Send to LB
            LoadBalancerProcessor lb = lbManager.getLBForPacket(job.tuple);
            lb.getInputQueue().push(job);
        }

        System.out.println("[Reader] Finished reading " + packetId + " packets");
        reader.close();
    }

    private PacketJob createPacketJob(PcapReader.RawPacket raw, PacketParser.ParsedPacket parsed, int packetId) {
        PacketJob job = new PacketJob();
        job.packetId = packetId;
        job.tsSec = raw.tsSec;
        job.tsUsec = raw.tsUsec;

        // Five-tuple
        job.tuple = new FiveTuple(
                FiveTuple.ipToInt(parsed.srcIp),
                FiveTuple.ipToInt(parsed.destIp),
                parsed.srcPort,
                parsed.destPort,
                parsed.protocol);

        job.tcpFlags = parsed.tcpFlags;
        job.data = raw.data;

        // Calculate offsets
        job.ethOffset = 0;
        job.ipOffset = 14;

        if (raw.data.length > 14) {
            int ipIhl = raw.data[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.transportOffset = 14 + ipHeaderLen;

            if (parsed.hasTcp && raw.data.length > job.transportOffset + 12) {
                int tcpDataOffset = (raw.data[job.transportOffset + 12] >> 4) & 0x0F;
                int tcpHeaderLen = tcpDataOffset * 4;
                job.payloadOffset = job.transportOffset + tcpHeaderLen;
            } else if (parsed.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;
            }

            if (job.payloadOffset < raw.data.length) {
                job.payloadLength = raw.data.length - job.payloadOffset;
            }
        }

        return job;
    }

    // ========== Output Thread ==========

    private void outputThreadFunc() {
        while (running || !outputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
            if (jobOpt.isPresent()) {
                writeOutputPacket(jobOpt.get());
            }
        }
    }

    private void handleOutput(PacketJob job, Connection.Action action) {
        if (action == Connection.Action.DROP) {
            droppedPackets.incrementAndGet();
            return;
        }
        forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    private void writeOutputHeader(PcapReader reader) {
        synchronized (outputMutex) {
            try {
                if (outputFile == null)
                    return;
                ByteBuffer hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
                hdr.putInt(0xA1B2C3D4); // magic
                hdr.putShort((short) 2); // version major
                hdr.putShort((short) 4); // version minor
                hdr.putInt(0); // thiszone
                hdr.putInt(0); // sigfigs
                hdr.putInt(65535); // snaplen
                hdr.putInt(1); // network (Ethernet)
                outputFile.write(hdr.array());
            } catch (IOException e) {
                System.err.println("[Output] Error writing header: " + e.getMessage());
            }
        }
    }

    private void writeOutputPacket(PacketJob job) {
        synchronized (outputMutex) {
            try {
                if (outputFile == null)
                    return;
                ByteBuffer pktHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                pktHdr.putInt((int) job.tsSec);
                pktHdr.putInt((int) job.tsUsec);
                pktHdr.putInt(job.data.length);
                pktHdr.putInt(job.data.length);
                outputFile.write(pktHdr.array());
                outputFile.write(job.data);
            } catch (IOException e) {
                System.err.println("[Output] Error writing packet: " + e.getMessage());
            }
        }
    }

    // ========== Rule Management API ==========

    public void blockIP(String ip) {
        if (ruleManager != null)
            ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        if (ruleManager != null)
            ruleManager.unblockIP(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null)
            ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        AppType app = AppType.fromString(appName);
        if (app != AppType.UNKNOWN)
            blockApp(app);
        else
            System.err.println("[ModularDPIEngine] Unknown app: " + appName);
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null)
            ruleManager.unblockApp(app);
    }

    public void unblockApp(String appName) {
        AppType app = AppType.fromString(appName);
        if (app != AppType.UNKNOWN)
            unblockApp(app);
    }

    public void blockDomain(String domain) {
        if (ruleManager != null)
            ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null)
            ruleManager.unblockDomain(domain);
    }

    public void blockPort(int port) {
        if (ruleManager != null)
            ruleManager.blockPort(port);
    }

    public void blockPort(String portStr) {
        try {
            blockPort(Integer.parseInt(portStr));
        } catch (NumberFormatException e) {
            System.err.println("[ModularDPIEngine] Invalid port: " + portStr);
        }
    }

    public void unblockPort(int port) {
        if (ruleManager != null)
            ruleManager.unblockPort(port);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========

    public String generateReport() {
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ PACKET STATISTICS                                             ║\n");
        sb.append(String.format("║   Total Packets:      %12d                        ║%n", totalPackets.get()));
        sb.append(String.format("║   Total Bytes:        %12d                        ║%n", totalBytes.get()));
        sb.append(String.format("║   TCP Packets:        %12d                        ║%n", tcpPackets.get()));
        sb.append(String.format("║   UDP Packets:        %12d                        ║%n", udpPackets.get()));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ FILTERING STATISTICS                                          ║\n");
        sb.append(String.format("║   Forwarded:          %12d                        ║%n", forwardedPackets.get()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                        ║%n", droppedPackets.get()));

        if (totalPackets.get() > 0) {
            double dropRate = 100.0 * droppedPackets.get() / totalPackets.get();
            sb.append(String.format("║   Drop Rate:          %11.2f%%                        ║%n", dropRate));
        }

        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            sb.append(String.format("║   LB Received:        %12d                        ║%n", lbStats.totalReceived));
            sb.append(
                    String.format("║   LB Dispatched:      %12d                        ║%n", lbStats.totalDispatched));
        }

        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ FAST PATH STATISTICS                                          ║\n");
            sb.append(String.format("║   FP Processed:       %12d                        ║%n", fpStats.totalProcessed));
            sb.append(String.format("║   FP Forwarded:       %12d                        ║%n", fpStats.totalForwarded));
            sb.append(String.format("║   FP Dropped:         %12d                        ║%n", fpStats.totalDropped));
            sb.append(
                    String.format("║   Active Connections: %12d                        ║%n", fpStats.totalConnections));
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ BLOCKING RULES                                                ║\n");
            sb.append(
                    String.format("║   Blocked IPs:        %12d                        ║%n", ruleStats.blockedIpCount));
            sb.append(String.format("║   Blocked Apps:       %12d                        ║%n",
                    ruleStats.blockedAppCount));
            sb.append(String.format("║   Blocked Domains:    %12d                        ║%n",
                    ruleStats.blockedDomainCount));
            sb.append(String.format("║   Blocked Ports:      %12d                        ║%n",
                    ruleStats.blockedPortCount));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    // ========== Main entry point ==========

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            return;
        }

        String inputFile = args[0];
        String outputFile = args[1];

        Config config = new Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        List<Integer> blockPorts = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--block-ip":
                    if (i + 1 < args.length)
                        blockIps.add(args[++i]);
                    break;
                case "--block-app":
                    if (i + 1 < args.length)
                        blockApps.add(args[++i]);
                    break;
                case "--block-domain":
                    if (i + 1 < args.length)
                        blockDomains.add(args[++i]);
                    break;
                case "--block-port":
                    if (i + 1 < args.length)
                        blockPorts.add(Integer.parseInt(args[++i]));
                    break;
                case "--rules":
                    if (i + 1 < args.length)
                        rulesFile = args[++i];
                    break;
                case "--lbs":
                    if (i + 1 < args.length)
                        config.numLoadBalancers = Integer.parseInt(args[++i]);
                    break;
                case "--fps":
                    if (i + 1 < args.length)
                        config.fpsPerLb = Integer.parseInt(args[++i]);
                    break;
                case "--verbose":
                    config.verbose = true;
                    break;
                case "--help":
                case "-h":
                    printUsage();
                    return;
            }
        }

        // Create engine
        ModularDPIEngine engine = new ModularDPIEngine(config);

        if (!engine.initialize()) {
            System.err.println("Failed to initialize DPI engine");
            return;
        }

        if (!rulesFile.isEmpty())
            engine.loadRules(rulesFile);
        for (String ip : blockIps)
            engine.blockIP(ip);
        for (String app : blockApps)
            engine.blockApp(app);
        for (int port : blockPorts)
            engine.blockPort(port);
        for (String domain : blockDomains)
            engine.blockDomain(domain);

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            return;
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }

    private static void printUsage() {
        System.out.println("""

                ╔══════════════════════════════════════════════════════════════╗
                ║                    DPI ENGINE v1.0 (Modular)                  ║
                ║               Deep Packet Inspection System                   ║
                ╚══════════════════════════════════════════════════════════════╝

                Usage: java dpi.ModularDPIEngine <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (e.g., YouTube, Facebook)
                  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
                  --block-port <port>    Block destination port number
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output
                """);
    }
}
