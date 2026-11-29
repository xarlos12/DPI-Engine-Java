package dpi;

import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Load Balancer Thread — distributes packets to Fast Path processors.
 *
 * Phase 0 fix: selectFP uses Math.floorMod to handle MIN_VALUE,
 * and uses a differently-remixed hash than LBManager so the two
 * levels are independent and all FPs receive traffic.
 */
public class LoadBalancerProcessor implements Runnable {

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    private final AtomicLong packetsReceived   = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);
    private final long[] perFpCounts;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancerProcessor(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId       = lbId;
        this.fpStartId  = fpStartId;
        this.numFps     = fpQueues.size();
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.fpQueues   = fpQueues;
        this.perFpCounts = new long[numFps];
    }

    public void start() {
        if (running.get()) return;
        running.set(true);
        thread = new Thread(this, "LB-" + lbId);
        thread.start();
    }

    public void stop() {
        if (!running.get()) return;
        running.set(false);
        inputQueue.shutdown();
        if (thread != null) {
            boolean interrupted = false;
            while (thread.isAlive()) {
                try { thread.join(); }
                catch (InterruptedException e) { interrupted = true; }
            }
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    @Override
    public void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                if (!running.get()) break;
                continue;
            }

            packetsReceived.incrementAndGet();

            int fpIndex = selectFP(jobOpt.get().tuple);
            fpQueues.get(fpIndex).push(jobOpt.get());

            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    /**
     * Phase 0 fix: use Math.floorMod and a primary-hash remix independent
     * from the LB-level remix in LBManager.
     */
    private int selectFP(FiveTuple tuple) {
        return Math.floorMod(FiveTuple.mixHash(tuple.hashCode(), 0x6b43a9b5), numFps);
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() { return inputQueue; }
    public int getId()         { return lbId; }
    public boolean isRunning() { return running.get(); }

    public static class LBStats {
        public long packetsReceived;
        public long packetsDispatched;
        public long[] perFpPackets;
    }

    public LBStats getStats() {
        LBStats stats = new LBStats();
        stats.packetsReceived  = packetsReceived.get();
        stats.packetsDispatched = packetsDispatched.get();
        stats.perFpPackets = Arrays.copyOf(perFpCounts, perFpCounts.length);
        return stats;
    }
}
