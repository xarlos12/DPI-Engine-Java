package dpi;

import java.util.*;
import java.util.function.Consumer;

/**
 * Connection Tracker — per-FP flow table.
 *
 * Phase 0 fix: getOrCreateConnection now uses the canonical (symmetric)
 * form of the tuple so that both directions of a flow share one Connection.
 */
public class ConnectionTracker {

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    private long totalSeen       = 0;
    private long classifiedCount = 0;
    private long blockedCount    = 0;

    public ConnectionTracker(int fpId) { this(fpId, 100000); }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    /**
     * Phase 0 fix: always look up / insert using the canonical tuple so both
     * directions resolve to the same Connection.  Returns the connection and
     * stores whether this packet is in the forward direction via
     * {@code conn.lastPacketForward}.
     */
    public Connection getOrCreateConnection(FiveTuple tuple) {
        FiveTuple key = tuple.canonical();

        Connection conn = connections.get(key);
        if (conn != null) {
            conn.lastPacketForward = key.isForward;
            return conn;
        }

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        conn = new Connection(key);
        conn.lastPacketForward = key.isForward;
        connections.put(key, conn);
        totalSeen++;
        return conn;
    }

    /** Get existing connection (checks canonical form). */
    public Connection getConnection(FiveTuple tuple) {
        return connections.get(tuple.canonical());
    }

    /**
     * Update connection with new packet.
     * Uses conn.lastPacketForward set during getOrCreateConnection.
     */
    public void updateConnection(Connection conn, long packetSize, boolean ignored) {
        if (conn == null) return;
        conn.lastSeenMs = System.currentTimeMillis();
        if (conn.lastPacketForward) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;
        if (conn.state != Connection.State.CLASSIFIED) {
            conn.appType = app;
            conn.sni = (sni != null) ? sni : "";
            conn.state = Connection.State.CLASSIFIED;
            classifiedCount++;
        }
    }

    public void blockConnection(Connection conn) {
        if (conn == null) return;
        conn.state  = Connection.State.BLOCKED;
        conn.action = Connection.Action.DROP;
        blockedCount++;
    }

    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple.canonical());
        if (conn != null) conn.state = Connection.State.CLOSED;
    }

    public int cleanupStale(int timeoutSec) {
        long now = System.currentTimeMillis();
        long timeoutMs = timeoutSec * 1000L;
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<FiveTuple, Connection> entry = it.next();
            Connection conn = entry.getValue();
            if (now - conn.lastSeenMs >= timeoutMs || conn.state == Connection.State.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public List<Connection> getAllConnections() { return new ArrayList<>(connections.values()); }
    public int getActiveCount()                 { return connections.size(); }
    public void forEach(Consumer<Connection> cb) { connections.values().forEach(cb); }
    public void clear()                         { connections.clear(); }
    public int getFpId()                        { return fpId; }

    public static class TrackerStats {
        public long activeConnections;
        public long totalConnectionsSeen;
        public long classifiedConnections;
        public long blockedConnections;
    }

    public TrackerStats getStats() {
        TrackerStats s = new TrackerStats();
        s.activeConnections      = connections.size();
        s.totalConnectionsSeen   = totalSeen;
        s.classifiedConnections  = classifiedCount;
        s.blockedConnections     = blockedCount;
        return s;
    }

    private void evictOldest() {
        if (connections.isEmpty()) return;
        FiveTuple oldestKey = null;
        long oldestTime = Long.MAX_VALUE;
        for (Map.Entry<FiveTuple, Connection> e : connections.entrySet()) {
            if (e.getValue().lastSeenMs < oldestTime) {
                oldestTime = e.getValue().lastSeenMs;
                oldestKey  = e.getKey();
            }
        }
        if (oldestKey != null) connections.remove(oldestKey);
    }
}
