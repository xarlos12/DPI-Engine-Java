package dpi;

import java.util.*;

/**
 * FP Manager — creates and manages multiple FP threads.
 * 
 * Port of FPManager from fast_path.h/.cpp
 */
public class FPManager {

    private final List<FastPathProcessor> fps = new ArrayList<>();

    public FPManager(int numFps, RuleManager ruleManager, FastPathProcessor.PacketOutputCallback outputCallback) {
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() {
        for (FastPathProcessor fp : fps)
            fp.start();
    }

    public void stopAll() {
        for (FastPathProcessor fp : fps)
            fp.stop();
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    /** Get all FP queues (for LB manager). */
    public List<ThreadSafeQueue<PacketJob>> getQueueList() {
        List<ThreadSafeQueue<PacketJob>> queues = new ArrayList<>();
        for (FastPathProcessor fp : fps) {
            queues.add(fp.getInputQueue());
        }
        return queues;
    }

    public int getNumFPs() {
        return fps.size();
    }

    // --- Aggregated stats ---

    public static class AggregatedStats {
        public long totalProcessed;
        public long totalForwarded;
        public long totalDropped;
        public long totalConnections;
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats fpStats = fp.getStats();
            stats.totalProcessed += fpStats.packetsProcessed;
            stats.totalForwarded += fpStats.packetsForwarded;
            stats.totalDropped += fpStats.packetsDropped;
            stats.totalConnections += fpStats.connectionsTracked;
        }
        return stats;
    }

    /** Generate classification report across all FPs. */
    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, Long> domainCounts = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;

        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.merge(conn.appType, 1L, Long::sum);
                if (conn.sni != null && !conn.sni.isEmpty()) {
                    domainCounts.merge(conn.sni, 1L, Long::sum);
                }
            });
        }

        for (Map.Entry<AppType, Long> entry : appCounts.entrySet()) {
            if (entry.getKey() == AppType.UNKNOWN)
                totalUnknown += entry.getValue();
            else
                totalClassified += entry.getValue();
        }

        StringBuilder sb = new StringBuilder();
        long total = totalClassified + totalUnknown;

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Connections:    %10d                           ║%n", total));
        sb.append(String.format("║ Classified:           %10d (%5.1f%%)                  ║%n",
                totalClassified, total > 0 ? (100.0 * totalClassified / total) : 0));
        sb.append(String.format("║ Unidentified:         %10d (%5.1f%%)                  ║%n",
                totalUnknown, total > 0 ? (100.0 * totalUnknown / total) : 0));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0;
            int barLen = (int) (pct / 5);
            String bar = "#".repeat(barLen);
            sb.append(String.format("║ %-15s%8d %5.1f%% %-20s   ║%n",
                    entry.getKey(), entry.getValue(), pct, bar));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
