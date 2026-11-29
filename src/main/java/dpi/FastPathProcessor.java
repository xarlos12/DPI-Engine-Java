package dpi;

import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Fast Path Processor Thread — DPI worker.
 *
 * Phase 0 fix:
 * - Removed per-packet "BLOCKED packet" System.out.println (library code
 *   must not write to stdout).
 * - blockConnection now records blockReason on the Connection.
 */
public class FastPathProcessor implements Runnable {

    @FunctionalInterface
    public interface PacketOutputCallback {
        void accept(PacketJob job, Connection.Action action);
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed   = new AtomicLong(0);
    private final AtomicLong packetsForwarded   = new AtomicLong(0);
    private final AtomicLong packetsDropped     = new AtomicLong(0);
    private final AtomicLong sniExtractions     = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this.fpId           = fpId;
        this.inputQueue     = new ThreadSafeQueue<>(10000);
        this.connTracker    = new ConnectionTracker(fpId);
        this.ruleManager    = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (running.get()) return;
        running.set(true);
        thread = new Thread(this, "FP-" + fpId);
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
                connTracker.cleanupStale(300);
                continue;
            }

            packetsProcessed.incrementAndGet();
            PacketJob job = jobOpt.get();
            Connection.Action action = processPacket(job);

            if (outputCallback != null) outputCallback.accept(job, action);

            if (action == Connection.Action.DROP) packetsDropped.incrementAndGet();
            else                                   packetsForwarded.incrementAndGet();
        }
    }

    private Connection.Action processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null) return Connection.Action.FORWARD;

        // Track PCAP timestamps on connection
        if (conn.firstTsSec == 0) conn.firstTsSec = job.tsSec;
        conn.lastTsSec = job.tsSec;

        connTracker.updateConnection(conn, job.data.length, conn.lastPacketForward);

        if (job.tuple.protocol == 6) updateTCPState(conn, job.tcpFlags);

        if (conn.state == Connection.State.BLOCKED) return Connection.Action.DROP;

        if (conn.state != Connection.State.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length) return;
        if (tryExtractSNI(job, conn))       return;
        if (tryExtractHTTPHost(job, conn))  return;
        if (tryExtractDNS(job, conn))       return;
        tryExtractQUICSNI(job, conn);
    }

    private boolean tryExtractSNI(PacketJob job, Connection conn) {
        if (job.tuple.protocol != 6 || job.tuple.dstPort != 443) return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength < 5) return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                Math.min(job.payloadOffset + job.payloadLength, job.data.length));
        Optional<String> sni = SNIExtractor.extractSNI(payload);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) classificationHits.incrementAndGet();
            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 80) return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0) return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                Math.min(job.payloadOffset + job.payloadLength, job.data.length));
        Optional<String> host = SNIExtractor.extractHTTPHost(payload);
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) classificationHits.incrementAndGet();
            return true;
        }
        return false;
    }

    private boolean tryExtractDNS(PacketJob job, Connection conn) {
        if (job.tuple.protocol != 17 || job.tuple.dstPort != 53) return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength < 5) return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                Math.min(job.payloadOffset + job.payloadLength, job.data.length));
        Optional<String> domain = SNIExtractor.extractDNSQuery(payload);
        if (domain.isPresent()) {
            AppType app = AppType.sniToAppType(domain.get());
            if (app == AppType.UNKNOWN) app = AppType.DNS;
            connTracker.classifyConnection(conn, app, domain.get());
            return true;
        }
        return false;
    }

    private boolean tryExtractQUICSNI(PacketJob job, Connection conn) {
        if (job.tuple.protocol != 17 || job.tuple.dstPort != 443) return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength < 5) return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                Math.min(job.payloadOffset + job.payloadLength, job.data.length));
        if (SNIExtractor.isQUICInitial(payload, 0, payload.length, job.tuple.dstPort)) {
            Optional<String> sni = SNIExtractor.extractQUICSNI(payload, 0, payload.length);
            if (sni.isPresent()) {
                sniExtractions.incrementAndGet();
                AppType app = AppType.sniToAppType(sni.get());
                if (app == AppType.UNKNOWN || app == AppType.HTTPS) app = AppType.QUIC;
                connTracker.classifyConnection(conn, app, sni.get());
                classificationHits.incrementAndGet();
                return true;
            }
            connTracker.classifyConnection(conn, AppType.QUIC, "");
            return true;
        }
        return false;
    }

    private Connection.Action checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) return Connection.Action.FORWARD;

        String srcIp = FiveTuple.intToIp(job.tuple.srcIp);
        RuleManager.BlockReason reason = ruleManager.shouldBlock(
                srcIp, job.tuple.dstPort, conn.appType, conn.sni);

        if (reason != null) {
            // No System.out.println here — library code must not write to stdout
            conn.blockReason = reason.type + ":" + reason.detail;
            connTracker.blockConnection(conn);
            return Connection.Action.DROP;
        }
        return Connection.Action.FORWARD;
    }

    private void updateTCPState(Connection conn, int tcpFlags) {
        final int SYN = 0x02, ACK = 0x10, FIN = 0x01, RST = 0x04;
        if ((tcpFlags & SYN) != 0) {
            if ((tcpFlags & ACK) != 0) conn.synAckSeen = true;
            else                        conn.synSeen    = true;
        }
        if (conn.synSeen && conn.synAckSeen && (tcpFlags & ACK) != 0) {
            if (conn.state == Connection.State.NEW) conn.state = Connection.State.ESTABLISHED;
        }
        if ((tcpFlags & FIN) != 0) conn.finSeen = true;
        if ((tcpFlags & RST) != 0) conn.state = Connection.State.CLOSED;
        if (conn.finSeen && (tcpFlags & ACK) != 0) conn.state = Connection.State.CLOSED;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() { return inputQueue; }
    public ConnectionTracker getConnectionTracker()   { return connTracker; }
    public int getId()         { return fpId; }
    public boolean isRunning() { return running.get(); }

    public static class FPStats {
        public long packetsProcessed;
        public long packetsForwarded;
        public long packetsDropped;
        public long connectionsTracked;
        public long sniExtractions;
        public long classificationHits;
    }

    public FPStats getStats() {
        FPStats stats = new FPStats();
        stats.packetsProcessed   = packetsProcessed.get();
        stats.packetsForwarded   = packetsForwarded.get();
        stats.packetsDropped     = packetsDropped.get();
        stats.connectionsTracked = connTracker.getActiveCount();
        stats.sniExtractions     = sniExtractions.get();
        stats.classificationHits = classificationHits.get();
        return stats;
    }
}
