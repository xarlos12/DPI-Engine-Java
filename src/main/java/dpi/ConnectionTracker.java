package dpi;

import java.util.*;
import java.util.function.Consumer;

/**
 * Connection Tracker — maintains flow table for all active connections.
 * 
 * Port of connection_tracker.h/.cpp
 * 
 * Each FP thread has its own ConnectionTracker instance (no sharing needed
 * since connections are consistently hashed to the same FP).
 * 
 * Features:
 * - Track connection state (NEW → ESTABLISHED → CLASSIFIED → CLOSED)
 * - Store classification results (app type, SNI)
 * - Maintain per-flow statistics
 * - Timeout inactive connections
 * - LRU eviction when flow table is full
 */
public class ConnectionTracker {

    private final int fpId;
    private final int maxConnections;

    // Flow table: FiveTuple → Connection
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    // Statistics
    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, 100000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    /**
     * Get or create connection entry.
     */
    public Connection getOrCreateConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null)
            return conn;

        // Check if we need to evict
        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        conn = new Connection(tuple);
        connections.put(tuple, conn);
        totalSeen++;
        return conn;
    }

    /**
     * Get existing connection (checks reverse tuple too for bidirectional
     * matching).
     */
    public Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null)
            return conn;

        // Try reverse tuple
        conn = connections.get(tuple.reverse());
        return conn; // may be null
    }

    /**
     * Update connection with new packet.
     */
    public void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn == null)
            return;

        conn.lastSeenMs = System.currentTimeMillis();

        if (isOutbound) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    /**
     * Mark connection as classified.
     */
    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null)
            return;

        if (conn.state != Connection.State.CLASSIFIED) {
            conn.appType = app;
            conn.sni = (sni != null) ? sni : "";
            conn.state = Connection.State.CLASSIFIED;
            classifiedCount++;
        }
    }

    /**
     * Mark connection as blocked.
     */
    public void blockConnection(Connection conn) {
        if (conn == null)
            return;

        conn.state = Connection.State.BLOCKED;
        conn.action = Connection.Action.DROP;
        blockedCount++;
    }

    /**
     * Mark connection as closed.
     */
    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.state = Connection.State.CLOSED;
        }
    }

    /**
     * Remove timed-out and closed connections.
     * 
     * @param timeoutSec timeout in seconds
     * @return number of connections removed
     */
    public int cleanupStale(int timeoutSec) {
        long now = System.currentTimeMillis();
        long timeoutMs = timeoutSec * 1000L;
        int removed = 0;

        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<FiveTuple, Connection> entry = it.next();
            Connection conn = entry.getValue();
            long ageMs = now - conn.lastSeenMs;

            if (ageMs > timeoutMs || conn.state == Connection.State.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    /** Get all connections (copy). */
    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    /** Get active connection count. */
    public int getActiveCount() {
        return connections.size();
    }

    /** Iterate over all connections. */
    public void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

    /** Clear all connections. */
    public void clear() {
        connections.clear();
    }

    /** Get FP ID. */
    public int getFpId() {
        return fpId;
    }

    // --- Statistics ---

    public static class TrackerStats {
        public long activeConnections;
        public long totalConnectionsSeen;
        public long classifiedConnections;
        public long blockedConnections;
    }

    public TrackerStats getStats() {
        TrackerStats stats = new TrackerStats();
        stats.activeConnections = connections.size();
        stats.totalConnectionsSeen = totalSeen;
        stats.classifiedConnections = classifiedCount;
        stats.blockedConnections = blockedCount;
        return stats;
    }

    // --- Private helpers ---

    /** Evict the oldest connection (LRU) when flow table is full. */
    private void evictOldest() {
        if (connections.isEmpty())
            return;

        FiveTuple oldestKey = null;
        long oldestTime = Long.MAX_VALUE;

        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            if (entry.getValue().lastSeenMs < oldestTime) {
                oldestTime = entry.getValue().lastSeenMs;
                oldestKey = entry.getKey();
            }
        }

        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}
