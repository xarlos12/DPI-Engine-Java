package dpi;

import java.util.*;

/**
 * LB Manager — creates and manages multiple Load Balancer threads.
 *
 * Phase 0 fix: Use Math.floorMod and a re-mixed hash for the second level
 * so that all FPs receive traffic regardless of hash parity.
 */
public class LBManager {

    private final List<LoadBalancerProcessor> lbs = new ArrayList<>();
    private final int fpsPerLb;

    public LBManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this.fpsPerLb = fpsPerLb;

        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<PacketJob>> lbFpQueues = new ArrayList<>();
            for (int i = 0; i < fpsPerLb; i++) {
                lbFpQueues.add(fpQueues.get(fpStart + i));
            }
            lbs.add(new LoadBalancerProcessor(lbId, lbFpQueues, fpStart));
        }
    }

    public void startAll() {
        for (LoadBalancerProcessor lb : lbs) lb.start();
    }

    public void stopAll() {
        for (LoadBalancerProcessor lb : lbs) lb.stop();
    }

    /**
     * Phase 0 fix: use Math.floorMod so Integer.MIN_VALUE is handled correctly,
     * and remix the hash with a secondary multiplier before the LB selection so
     * the LB index and FP index are derived from independent bit-patterns.
     */
    public LoadBalancerProcessor getLBForPacket(FiveTuple tuple) {
        int h = tuple.hashCode();
        // secondary remix for LB level — multiply by a different prime
        int lbIndex = Math.floorMod(h * 0x9e3779b1, lbs.size());
        return lbs.get(lbIndex);
    }

    public LoadBalancerProcessor getLB(int id) { return lbs.get(id); }

    public int getNumLBs() { return lbs.size(); }

    // --- Aggregated stats ---

    public static class AggregatedStats {
        public long totalReceived;
        public long totalDispatched;
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (LoadBalancerProcessor lb : lbs) {
            LoadBalancerProcessor.LBStats lbStats = lb.getStats();
            stats.totalReceived  += lbStats.packetsReceived;
            stats.totalDispatched += lbStats.packetsDispatched;
        }
        return stats;
    }
}
