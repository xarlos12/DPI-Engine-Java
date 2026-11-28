package dpi;

import java.io.*;
import java.util.*;

/**
 * Single-Threaded DPI Engine.
 * Port of main_working.cpp from C++.
 *
 * Reads a PCAP file, inspects each packet, classifies flows,
 * applies blocking rules, and writes filtered packets to output.
 *
 * Usage: java dpi.DPIEngine <input.pcap> <output.pcap> [options]
 * --block-ip <ip> Block source IP
 * --block-app <app> Block application (YouTube, Facebook, etc.)
 * --block-domain <dom> Block domain (substring match)
 */
public class DPIEngine {

    // Flow entry for connection tracking
    static class Flow {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            return;
        }

        String inputFile = args[0];
        String outputFile = args[1];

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
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0 (Java)                    ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();

        // Open input PCAP
        PcapReader reader = new PcapReader();
        try {
            if (!reader.open(inputFile)) {
                return;
            }
        } catch (IOException e) {
            System.err.println("Error: Cannot open input file: " + e.getMessage());
            return;
        }

        // Open output PCAP
        DataOutputStream output;
        try {
            output = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(outputFile)));
            reader.writeMatchingGlobalHeader(output);
        } catch (IOException e) {
            System.err.println("Error: Cannot open output file: " + e.getMessage());
            reader.close();
            return;
        }

        // Flow table
        Map<FiveTuple, Flow> flows = new HashMap<>();

        // Statistics
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;
        Map<AppType, Long> appStats = new EnumMap<>(AppType.class);

        System.out.println("[DPI] Processing packets...");

        PcapReader.RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            totalPackets++;

            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data, raw.tsSec, raw.tsUsec);
            if (parsed == null)
                continue;
            if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp))
                continue;

            // Create five-tuple
            FiveTuple tuple = new FiveTuple();
            tuple.srcIp = FiveTuple.parseIP(parsed.srcIp);
            tuple.dstIp = FiveTuple.parseIP(parsed.destIp);
            tuple.srcPort = parsed.srcPort;
            tuple.dstPort = parsed.destPort;
            tuple.protocol = parsed.protocol;

            // Get or create flow
            Flow flow = flows.get(tuple);
            if (flow == null) {
                flow = new Flow();
                flow.tuple = tuple;
                flows.put(tuple, flow);
            }
            flow.packets++;
            flow.bytes += raw.data.length;

            // SNI extraction for HTTPS (port 443)
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS) &&
                    flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 443) {

                int payloadOffset = computePayloadOffset(raw.data, parsed);
                if (payloadOffset >= 0 && payloadOffset < raw.data.length) {
                    int payloadLen = raw.data.length - payloadOffset;
                    if (payloadLen > 5) {
                        Optional<String> sni = SNIExtractor.extractSNI(raw.data, payloadOffset, payloadLen);
                        if (sni.isPresent()) {
                            flow.sni = sni.get();
                            flow.appType = AppType.sniToAppType(sni.get());
                        }
                    }
                }
            }

            // HTTP Host extraction (port 80)
            if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP) &&
                    flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 80) {

                int payloadOffset = computePayloadOffset(raw.data, parsed);
                if (payloadOffset >= 0 && payloadOffset < raw.data.length) {
                    int payloadLen = raw.data.length - payloadOffset;
                    Optional<String> host = SNIExtractor.extractHTTPHost(raw.data, payloadOffset, payloadLen);
                    if (host.isPresent()) {
                        flow.sni = host.get();
                        flow.appType = AppType.sniToAppType(host.get());
                    }
                }
            }

            // DNS classification
            if (flow.appType == AppType.UNKNOWN &&
                    (parsed.destPort == 53 || parsed.srcPort == 53)) {
                flow.appType = AppType.DNS;
            }

            // Port-based fallback
            if (flow.appType == AppType.UNKNOWN) {
                if (parsed.destPort == 443)
                    flow.appType = AppType.HTTPS;
                else if (parsed.destPort == 80)
                    flow.appType = AppType.HTTP;
            }

            // Check blocking rules
            if (!flow.blocked) {
                flow.blocked = rules.isBlocked(tuple.srcIp, tuple.dstPort, flow.appType, flow.sni);
                if (flow.blocked) {
                    System.out.print("[BLOCKED] " + parsed.srcIp + " -> " + parsed.destIp +
                            " (" + flow.appType);
                    if (!flow.sni.isEmpty())
                        System.out.print(": " + flow.sni);
                    System.out.println(")");
                }
            }

            // Update app stats
            appStats.merge(flow.appType, 1L, Long::sum);

            // Forward or drop
            if (flow.blocked) {
                dropped++;
            } else {
                forwarded++;
                try {
                    PcapReader.writePacket(output, raw.tsSec, raw.tsUsec, raw.data);
                } catch (IOException e) {
                    System.err.println("Error writing packet: " + e.getMessage());
                }
            }
        }

        reader.close();
        try {
            output.close();
        } catch (IOException ignored) {
        }

        // Print report
        printReport(totalPackets, forwarded, dropped, flows.size(), appStats, flows);
        System.out.println("\nOutput written to: " + outputFile);
    }

    /**
     * Compute the payload offset (after Ethernet + IP + TCP/UDP headers).
     */
    private static int computePayloadOffset(byte[] data, PacketParser.ParsedPacket parsed) {
        int offset = 14; // Ethernet header
        if (data.length <= 14)
            return -1;

        int ipIhl = data[14] & 0x0F;
        offset += ipIhl * 4;

        if (parsed.hasTcp) {
            if (offset + 12 < data.length) {
                int tcpOffset = (data[offset + 12] & 0xFF) >> 4;
                offset += tcpOffset * 4;
            } else {
                return -1;
            }
        } else if (parsed.hasUdp) {
            offset += 8;
        }

        return offset;
    }

    private static void printReport(long total, long forwarded, long dropped, int flowCount,
            Map<AppType, Long> appStats, Map<FiveTuple, Flow> flows) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                             ║%n", total);
        System.out.printf("║ Forwarded:          %10d                             ║%n", forwarded);
        System.out.printf("║ Dropped:            %10d                             ║%n", dropped);
        System.out.printf("║ Active Flows:       %10d                             ║%n", flowCount);
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        // Sort by count descending
        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appStats.entrySet());
        sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sorted) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0;
            int barLen = (int) (pct / 5);
            String bar = "#".repeat(barLen);

            System.out.printf("║ %-15s%8d %5.1f%% %-20s  ║%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, bar);
        }

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        // List unique SNIs
        System.out.println("\n[Detected Applications/Domains]");
        Map<String, AppType> uniqueSnis = new LinkedHashMap<>();
        for (Flow flow : flows.values()) {
            if (flow.sni != null && !flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> entry : uniqueSnis.entrySet()) {
            System.out.println("  - " + entry.getKey() + " -> " + entry.getValue());
        }
    }

    private static void printUsage() {
        System.out.println("""

                DPI Engine - Deep Packet Inspection System (Java Port)
                ======================================================

                Usage: java dpi.DPIEngine <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block traffic from source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring match)
                  --block-port <port>    Block destination port number

                Example:
                  java dpi.DPIEngine capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }
}
