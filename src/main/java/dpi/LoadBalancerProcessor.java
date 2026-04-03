package dpi;

import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Load Balancer Thread — distributes packets to Fast Path processors.
 * 
 * Port of load_balancer.h/.cpp
 * 
 * Architecture:
 * Reader Thread → LB Queues → LB Threads → FP Queues → FP Threads
 * 
 * Each LB thread:
 * 1. Receives packets from its input queue (fed by reader)
 * 2. Hashes the five-tuple to determine target FP
 * 3. Forwards packet to appropriate FP queue
 * 
 * Load Balancing Strategy:
 * - Consistent hashing ensures same flow always goes to same FP
 * - Critical for proper connection tracking and DPI
 */
public class LoadBalancerProcessor implements Runnable {

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    // Statistics
    private final AtomicLong packetsReceived = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);
    private final long[] perFpCounts;

    // Thread control
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancerProcessor(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.fpQueues = fpQueues;
        this.perFpCounts = new long[numFps];
    }

    // --- Thread lifecycle ---

    public void start() {
        if (running.get())
            return;
        running.set(true);
        thread = new Thread(this, "LB-" + lbId);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId
                + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    public void stop() {
        if (!running.get())
            return;
        running.set(false);
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join(5000);
            } catch (InterruptedException ignored) {
            }
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    @Override
    public void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty())
                continue;

            packetsReceived.incrementAndGet();

            // Select target FP based on five-tuple hash
            int fpIndex = selectFP(jobOpt.get().tuple);

            // Push to selected FP's queue
            fpQueues.get(fpIndex).push(jobOpt.get());

            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    /**
     * Select FP based on five-tuple hash (consistent hashing).
     */
    private int selectFP(FiveTuple tuple) {
        int hash = Math.abs(tuple.hashCode());
        return hash % numFps;
    }

    // --- Accessors ---

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }

    // --- Statistics ---

    public static class LBStats {
        public long packetsReceived;
        public long packetsDispatched;
        public long[] perFpPackets;
    }

    public LBStats getStats() {
        LBStats stats = new LBStats();
        stats.packetsReceived = packetsReceived.get();
        stats.packetsDispatched = packetsDispatched.get();
        stats.perFpPackets = Arrays.copyOf(perFpCounts, perFpCounts.length);
        return stats;
    }
}
