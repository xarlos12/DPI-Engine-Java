package dpi;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ConnectionTrackerTest {

    @Test
    void testGetOrCreateConnection() {
        ConnectionTracker ct = new ConnectionTracker(0);
        FiveTuple tuple = new FiveTuple(
                FiveTuple.parseIP("192.168.1.1"),
                FiveTuple.parseIP("10.0.0.1"),
                12345, 80, 6);
        Connection conn = ct.getOrCreateConnection(tuple);
        assertNotNull(conn);
        assertEquals(Connection.State.NEW, conn.state);
    }

    @Test
    void testSameFlowReturnsSameConnection() {
        ConnectionTracker ct = new ConnectionTracker(0);
        FiveTuple tuple = new FiveTuple(1, 2, 80, 443, 6);
        Connection c1 = ct.getOrCreateConnection(tuple);
        Connection c2 = ct.getOrCreateConnection(tuple);
        assertSame(c1, c2);
    }

    @Test
    void testBidirectionalLookup() {
        ConnectionTracker ct = new ConnectionTracker(0);
        FiveTuple fwd = new FiveTuple(1, 2, 80, 443, 6);
        Connection c1 = ct.getOrCreateConnection(fwd);
        // getConnection checks reverse tuple
        Connection c2 = ct.getConnection(fwd.reverse());
        assertSame(c1, c2);
    }

    @Test
    void testClassifyConnection() {
        ConnectionTracker ct = new ConnectionTracker(0);
        Connection conn = ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        ct.classifyConnection(conn, AppType.YOUTUBE, "youtube.com");
        assertEquals(Connection.State.CLASSIFIED, conn.state);
        assertEquals(AppType.YOUTUBE, conn.appType);
        assertEquals("youtube.com", conn.sni);
    }

    @Test
    void testBlockConnection() {
        ConnectionTracker ct = new ConnectionTracker(0);
        Connection conn = ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        ct.blockConnection(conn);
        assertEquals(Connection.State.BLOCKED, conn.state);
    }

    @Test
    void testUpdateConnection() {
        ConnectionTracker ct = new ConnectionTracker(0);
        Connection conn = ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        ct.updateConnection(conn, 100, true);
        ct.updateConnection(conn, 200, false);
        assertEquals(2, conn.totalPackets());
        assertEquals(300, conn.totalBytes());
    }

    @Test
    void testActiveCount() {
        ConnectionTracker ct = new ConnectionTracker(0);
        assertEquals(0, ct.getActiveCount());
        ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        assertEquals(1, ct.getActiveCount());
        ct.getOrCreateConnection(new FiveTuple(3, 4, 90, 8080, 17));
        assertEquals(2, ct.getActiveCount());
    }

    @Test
    void testCleanupStale_longTimeout() {
        ConnectionTracker ct = new ConnectionTracker(0);
        ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        ct.cleanupStale(9999);
        assertEquals(1, ct.getActiveCount());
    }

    @Test
    void testCleanupStale_zeroTimeout() {
        ConnectionTracker ct = new ConnectionTracker(0);
        ct.getOrCreateConnection(new FiveTuple(1, 2, 80, 443, 6));
        ct.cleanupStale(0);
        assertEquals(0, ct.getActiveCount());
    }

    @Test
    void testDifferentTrackers() {
        ConnectionTracker ct1 = new ConnectionTracker(0);
        ConnectionTracker ct2 = new ConnectionTracker(1);
        FiveTuple tuple = new FiveTuple(1, 2, 80, 443, 6);
        assertNotSame(ct1.getOrCreateConnection(tuple), ct2.getOrCreateConnection(tuple));
    }
}
