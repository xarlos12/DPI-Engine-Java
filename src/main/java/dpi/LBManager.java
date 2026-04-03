package dpi;

import java.util.*;

/**
 * LB Manager — creates and manages multiple Load Balancer threads.
 * 
 * Port of LBManager from load_balancer.h/.cpp
 */
public class LBManager {

    private final List<LoadBalancerProcessor> lbs = new ArrayList<>();
    private final int fpsPerLb;

    /**
     * Create LBs, each handling a subset of FPs.
     * 
     * @param numLbs   Number of load balancer threads
     * @param fpsPerLb Number of FP threads per LB
     * @param fpQueues All FP input queues
     */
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

        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    public void startAll() {
        for (LoadBalancerProcessor lb : lbs)
            lb.start();
    }

    public void stopAll() {
        for (LoadBalancerProcessor lb : lbs)
            lb.stop();
    }

    /** Get the LB responsible for a given packet based on hash. */
    public LoadBalancerProcessor getLBForPacket(FiveTuple tuple) {
        int hash = Math.abs(tuple.hashCode());
        int lbIndex = hash % lbs.size();
        return lbs.get(lbIndex);
    }

    public LoadBalancerProcessor getLB(int id) {
        return lbs.get(id);
    }

    public int getNumLBs() {
        return lbs.size();
    }

    // --- Aggregated stats ---

    public static class AggregatedStats {
        public long totalReceived;
        public long totalDispatched;
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (LoadBalancerProcessor lb : lbs) {
            LoadBalancerProcessor.LBStats lbStats = lb.getStats();
            stats.totalReceived += lbStats.packetsReceived;
            stats.totalDispatched += lbStats.packetsDispatched;
        }
        return stats;
    }
}
