package dpi;

import java.util.*;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Global Connection Table — aggregates stats from all FP trackers.
 * 
 * Port of GlobalConnectionTable from connection_tracker.h/.cpp
 */
public class GlobalConnectionTable {

    private final List<ConnectionTracker> trackers;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    public GlobalConnectionTable(int numFps) {
        trackers = new ArrayList<>(Collections.nCopies(numFps, null));
    }

    /** Register an FP's tracker. */
    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId < trackers.size()) {
                trackers.set(fpId, tracker);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    // --- Aggregated Statistics ---

    public static class GlobalStats {
        public long totalActiveConnections;
        public long totalConnectionsSeen;
        public Map<AppType, Long> appDistribution = new HashMap<>();
        public List<Map.Entry<String, Long>> topDomains = new ArrayList<>();
    }

    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();

            for (ConnectionTracker tracker : trackers) {
                if (tracker == null)
                    continue;

                ConnectionTracker.TrackerStats ts = tracker.getStats();
                stats.totalActiveConnections += ts.activeConnections;
                stats.totalConnectionsSeen += ts.totalConnectionsSeen;

                tracker.forEach(conn -> {
                    stats.appDistribution.merge(conn.appType, 1L, Long::sum);
                    if (conn.sni != null && !conn.sni.isEmpty()) {
                        domainCounts.merge(conn.sni, 1L, Long::sum);
                    }
                });
            }

            // Get top 20 domains
            List<Map.Entry<String, Long>> domainList = new ArrayList<>(domainCounts.entrySet());
            domainList.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
            int limit = Math.min(domainList.size(), 20);
            stats.topDomains = domainList.subList(0, limit);

            return stats;
        } finally {
            lock.readLock().unlock();
        }
    }

    /** Generate formatted report. */
    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder sb = new StringBuilder();

        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Active Connections:     %10d                          ║%n",
                stats.totalActiveConnections));
        sb.append(String.format("║ Total Connections Seen: %10d                          ║%n",
                stats.totalConnectionsSeen));

        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION BREAKDOWN                      ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = stats.appDistribution.values().stream().mapToLong(Long::longValue).sum();

        // Sort by count
        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0;
            sb.append(String.format("║ %-20s%10d (%5.1f%%)           ║%n",
                    entry.getKey(), entry.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║                      TOP DOMAINS                             ║\n");
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");

            for (Map.Entry<String, Long> entry : stats.topDomains) {
                String domain = entry.getKey();
                if (domain.length() > 35)
                    domain = domain.substring(0, 32) + "...";
                sb.append(String.format("║ %-40s%10d           ║%n", domain, entry.getValue()));
            }
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
