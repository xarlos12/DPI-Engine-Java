package dpi;

import java.util.*;

/**
 * AnalysisResult — structured output of a DPI engine run.
 *
 * This class is built by ModularDPIEngine after all workers stop.
 * It is serialised to JSON by the API layer.
 *
 * Phase 0: library code (Phase 1 uses this for HTTP responses).
 */
public class AnalysisResult {

    public static final int MAX_FLOWS  = 2000;
    public static final int MAX_EVENTS = 5000;

    // ---- Summary ----
    public Summary summary = new Summary();

    // ---- Per-app stats ----
    public List<AppStat> apps = new ArrayList<>();

    // ---- Top domains ----
    public List<DomainStat> domains = new ArrayList<>();

    // ---- Flow list (capped) ----
    public List<FlowEntry> flows = new ArrayList<>();

    // ---- Timeline events (capped) ----
    public List<Event> events = new ArrayList<>();

    // ---- Applied rules (echo back what was submitted) ----
    public Map<String, Object> appliedRules = new LinkedHashMap<>();

    // ---- Download UUID ----
    public String downloadId;

    // ---- Notes / warnings ----
    public List<String> notes = new ArrayList<>();

    // =================================================================

    public static class Summary {
        public long totalPackets;
        public long totalBytes;
        public long tcpPackets;
        public long udpPackets;
        public long forwardedPackets;
        public long droppedPackets;
        public long blockedBytes;
        public long totalFlows;
        public long classifiedFlows;
        public long unknownFlows;
        public long processingMs;
    }

    public static class AppStat {
        public String app;
        public long   flows;
        public long   packets;
        public long   bytes;
        public long   blockedPackets;
        public long   blockedBytes;
    }

    public static class DomainStat {
        public String  domain;
        public String  app;
        public long    flows;
        public long    packets;
        public long    bytes;
        public boolean blocked;
    }

    public static class FlowEntry {
        public int    id;
        public String src;
        public int    srcPort;
        public String dst;
        public int    dstPort;
        public String proto;
        public String app;
        public String sni;
        public long   packets;
        public long   bytes;
        public long   firstTs;   // PCAP timestamp seconds
        public long   lastTs;    // PCAP timestamp seconds
        public String state;
        public String action;
        public String blockReason;
    }

    public static class Event {
        public long   ts;        // PCAP timestamp seconds
        public int    flowId;
        public String type;      // CLASSIFIED | BLOCKED
        public String app;
        public String sni;
    }
}
