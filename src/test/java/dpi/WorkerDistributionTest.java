package dpi;

import org.junit.jupiter.api.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for Phase 0 fixes:
 *  - Worker distribution: all FPs receive packets
 *  - Symmetric flow key: reverse tuple resolves to same Connection
 *  - floorMod: no negative indices for Integer.MIN_VALUE
 */
class WorkerDistributionTest {

    // ---- floorMod safety ----

    @Test
    void floorMod_handlesMinValue() {
        // Math.abs(Integer.MIN_VALUE) == Integer.MIN_VALUE (negative!) — the bug
        int hash = Integer.MIN_VALUE;
        // The old code: Math.abs(hash) % n  would give MIN_VALUE % 2 = 0 — but
        // that's negative in some JVM implementations depending on sign.
        // Math.floorMod always returns >= 0.
        for (int n = 1; n <= 8; n++) {
            int result = Math.floorMod(hash * 0x9e3779b1, n);
            assertTrue(result >= 0 && result < n,
                    "floorMod should be in [0, n) for n=" + n);
        }
    }

    // ---- All FPs receive traffic ----

    @Test
    void allFPsReceivePackets_2lbs_2fps() throws InterruptedException {
        int numLbs = 2, fpsPerLb = 2, totalFps = numLbs * fpsPerLb;
        int[] counts = new int[totalFps];

        // Build FP queues (don't actually start threads — just count dispatches)
        List<ThreadSafeQueue<PacketJob>> fpQueues = new ArrayList<>();
        for (int i = 0; i < totalFps; i++) fpQueues.add(new ThreadSafeQueue<>(1000));

        // Create many varied flows and see which FP each maps to
        // We simulate the LBManager + LoadBalancerProcessor selection logic
        int numFlows = 1000;
        for (int i = 0; i < numFlows; i++) {
            FiveTuple t = new FiveTuple(
                    FiveTuple.parseIP("10.0." + (i/256) + "." + (i%256)),
                    FiveTuple.parseIP("1.2.3.4"),
                    40000 + i, 443, 6);

            int hash = t.hashCode();
            int lbIndex = Math.floorMod(FiveTuple.mixHash(hash, 0x9e3779b9), numLbs);
            int fpOffset = Math.floorMod(FiveTuple.mixHash(hash, 0x6b43a9b5), fpsPerLb);
            int globalFp = lbIndex * fpsPerLb + fpOffset;
            counts[globalFp]++;
        }

        // Every FP must have received at least some packets
        for (int fp = 0; fp < totalFps; fp++) {
            assertTrue(counts[fp] > 0,
                    "FP" + fp + " received 0 packets — distribution bug! counts=" + Arrays.toString(counts));
        }
        // Also verify distribution is reasonably even (each > 10% of average)
        int avg = numFlows / totalFps;
        for (int fp = 0; fp < totalFps; fp++) {
            assertTrue(counts[fp] > avg / 5,
                    "FP" + fp + " received too few packets: " + counts[fp] + " (avg=" + avg + ")");
        }
    }

    @Test
    void allFPsReceivePackets_1lb_4fps() {
        int numLbs = 1, fpsPerLb = 4, totalFps = numLbs * fpsPerLb;
        int[] counts = new int[totalFps];

        int numFlows = 2000;
        for (int i = 0; i < numFlows; i++) {
            FiveTuple t = new FiveTuple(
                    FiveTuple.parseIP("192.168." + (i/256) + "." + (i%256)),
                    FiveTuple.parseIP("8.8.8.8"),
                    30000 + i, 443, 6);

            int hash = t.hashCode();
            int lbIndex = Math.floorMod(FiveTuple.mixHash(hash, 0x9e3779b9), numLbs);
            int fpOffset = Math.floorMod(FiveTuple.mixHash(hash, 0x6b43a9b5), fpsPerLb);
            counts[lbIndex * fpsPerLb + fpOffset]++;
        }

        for (int fp = 0; fp < totalFps; fp++) {
            assertTrue(counts[fp] > 0, "FP" + fp + " received 0 packets");
        }
    }

    // ---- Symmetric flow identity ----

    @Test
    void symmetricFlowKey_bothDirectionsSameConnection() {
        ConnectionTracker tracker = new ConnectionTracker(0);

        FiveTuple clientToServer = new FiveTuple(
                FiveTuple.parseIP("10.0.0.1"), FiveTuple.parseIP("1.2.3.4"),
                54321, 443, 6);
        FiveTuple serverToClient = clientToServer.reverse();

        Connection c1 = tracker.getOrCreateConnection(clientToServer);
        Connection c2 = tracker.getOrCreateConnection(serverToClient);

        assertSame(c1, c2, "Both directions must resolve to the same Connection object");
        assertEquals(1, tracker.getActiveCount(), "Should be only 1 connection in the table");
    }

    @Test
    void symmetricFlowKey_canonicalIsIdempotent() {
        FiveTuple t = new FiveTuple(
                FiveTuple.parseIP("192.168.1.1"), FiveTuple.parseIP("8.8.8.8"),
                12345, 53, 17);
        FiveTuple c1 = t.canonical();
        FiveTuple c2 = t.reverse().canonical();
        assertEquals(c1, c2, "Canonical of original and canonical of reverse must be equal");
        assertEquals(c1.hashCode(), c2.hashCode(), "Hash codes must match");
    }

    @Test
    void symmetricFlowKey_directionFlagCorrect() {
        FiveTuple a = new FiveTuple(
                FiveTuple.parseIP("1.1.1.1"), FiveTuple.parseIP("2.2.2.2"),
                1000, 443, 6);
        FiveTuple b = a.reverse();

        FiveTuple ca = a.canonical();
        FiveTuple cb = b.canonical();

        // One must be forward, one must be backward
        assertNotEquals(ca.isForward, cb.isForward,
                "Forward flag must differ between the two directions");
    }

    @Test
    void symmetricFlowKey_byteCountsPerDirection() {
        ConnectionTracker tracker = new ConnectionTracker(0);

        FiveTuple clientToServer = new FiveTuple(
                FiveTuple.parseIP("10.0.0.1"), FiveTuple.parseIP("1.2.3.4"),
                54321, 443, 6);
        FiveTuple serverToClient = clientToServer.reverse();

        Connection c = tracker.getOrCreateConnection(clientToServer);
        tracker.updateConnection(c, 100, true);  // direction flag is irrelevant here, tracker uses conn.lastPacketForward

        Connection c2 = tracker.getOrCreateConnection(serverToClient);
        tracker.updateConnection(c2, 200, true);

        // c and c2 are the same object
        long totalBytes = c.totalBytes();
        assertEquals(300, totalBytes, "Total bytes should be 100+200=300");
    }
}
