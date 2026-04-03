package dpi;

import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Fast Path Processor Thread — DPI worker.
 * 
 * Port of fast_path.h/.cpp
 * 
 * Each FP thread is responsible for:
 * 1. Receiving packets from its input queue (fed by LB)
 * 2. Connection tracking (maintaining flow state)
 * 3. Deep Packet Inspection (SNI extraction, protocol detection)
 * 4. Rule matching (blocking decisions)
 * 5. Forwarding or dropping packets
 */
public class FastPathProcessor implements Runnable {

    /** Callback for packet output. */
    @FunctionalInterface
    public interface PacketOutputCallback {
        void accept(PacketJob job, Connection.Action action);
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    // Statistics
    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    // Thread control
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this.fpId = fpId;
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    // --- Thread lifecycle ---

    public void start() {
        if (running.get())
            return;
        running.set(true);
        thread = new Thread(this, "FP-" + fpId);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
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
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    @Override
    public void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);

            if (jobOpt.isEmpty()) {
                // Periodically cleanup stale connections
                connTracker.cleanupStale(300);
                continue;
            }

            packetsProcessed.incrementAndGet();
            PacketJob job = jobOpt.get();

            // Process the packet
            Connection.Action action = processPacket(job);

            // Call output callback
            if (outputCallback != null) {
                outputCallback.accept(job, action);
            }

            // Update stats
            if (action == Connection.Action.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    // --- Packet processing ---

    private Connection.Action processPacket(PacketJob job) {
        // Get or create connection
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null)
            return Connection.Action.FORWARD;

        // Update connection stats
        connTracker.updateConnection(conn, job.data.length, true);

        // Update TCP state if applicable
        if (job.tuple.protocol == 6) { // TCP
            updateTCPState(conn, job.tcpFlags);
        }

        // If connection is already blocked, drop immediately
        if (conn.state == Connection.State.BLOCKED) {
            return Connection.Action.DROP;
        }

        // If not yet classified, try to inspect payload
        if (conn.state != Connection.State.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        // Check rules
        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length)
            return;

        // Try TLS SNI extraction first
        if (tryExtractSNI(job, conn))
            return;

        // Try HTTP Host header extraction
        if (tryExtractHTTPHost(job, conn))
            return;

        // Check for DNS (port 53)
        if (job.tuple.dstPort == 53 || job.tuple.srcPort == 53) {
            byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                    job.payloadOffset + job.payloadLength);
            Optional<String> domain = SNIExtractor.extractDNSQuery(payload);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        // Try QUIC SNI extraction (UDP port 443)
        if (tryExtractQUICSNI(job, conn))
            return;

        // Basic port-based classification as fallback
        if (job.tuple.dstPort == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dstPort == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSNI(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 443 && job.payloadLength < 50)
            return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0)
            return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                job.payloadOffset + job.payloadLength);
        Optional<String> sni = SNIExtractor.extractSNI(payload);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 80)
            return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0)
            return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                job.payloadOffset + job.payloadLength);
        Optional<String> host = SNIExtractor.extractHTTPHost(payload);
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            connTracker.classifyConnection(conn, app, host.get());

            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractQUICSNI(PacketJob job, Connection conn) {
        // QUIC runs on UDP port 443
        if (job.tuple.protocol != 17 || job.tuple.dstPort != 443)
            return false;
        if (job.payloadOffset >= job.data.length || job.payloadLength < 5)
            return false;

        byte[] payload = Arrays.copyOfRange(job.data, job.payloadOffset,
                job.payloadOffset + job.payloadLength);
        if (SNIExtractor.isQUICInitial(payload, 0, payload.length, job.tuple.dstPort)) {
            Optional<String> sni = SNIExtractor.extractQUICSNI(payload, 0, payload.length);
            if (sni.isPresent()) {
                sniExtractions.incrementAndGet();
                AppType app = AppType.sniToAppType(sni.get());
                if (app == AppType.UNKNOWN || app == AppType.HTTPS) {
                    app = AppType.QUIC;
                }
                connTracker.classifyConnection(conn, app, sni.get());
                classificationHits.incrementAndGet();
                return true;
            }
            // Even without SNI, mark as QUIC
            connTracker.classifyConnection(conn, AppType.QUIC, "");
            return true;
        }
        return false;
    }

    private Connection.Action checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null)
            return Connection.Action.FORWARD;

        String srcIp = FiveTuple.intToIp(job.tuple.srcIp);

        RuleManager.BlockReason reason = ruleManager.shouldBlock(
                srcIp, job.tuple.dstPort, conn.appType, conn.sni);

        if (reason != null) {
            System.out.println("[FP" + fpId + "] BLOCKED packet: " +
                    reason.type + " " + reason.detail);
            connTracker.blockConnection(conn);
            return Connection.Action.DROP;
        }

        return Connection.Action.FORWARD;
    }

    private void updateTCPState(Connection conn, int tcpFlags) {
        final int SYN = 0x02, ACK = 0x10, FIN = 0x01, RST = 0x04;

        if ((tcpFlags & SYN) != 0) {
            if ((tcpFlags & ACK) != 0) {
                conn.synAckSeen = true;
            } else {
                conn.synSeen = true;
            }
        }

        if (conn.synSeen && conn.synAckSeen && (tcpFlags & ACK) != 0) {
            if (conn.state == Connection.State.NEW) {
                conn.state = Connection.State.ESTABLISHED;
            }
        }

        if ((tcpFlags & FIN) != 0)
            conn.finSeen = true;
        if ((tcpFlags & RST) != 0)
            conn.state = Connection.State.CLOSED;
        if (conn.finSeen && (tcpFlags & ACK) != 0)
            conn.state = Connection.State.CLOSED;
    }

    // --- Accessors ---

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    // --- Statistics ---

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
        stats.packetsProcessed = packetsProcessed.get();
        stats.packetsForwarded = packetsForwarded.get();
        stats.packetsDropped = packetsDropped.get();
        stats.connectionsTracked = connTracker.getActiveCount();
        stats.sniExtractions = sniExtractions.get();
        stats.classificationHits = classificationHits.get();
        return stats;
    }
}
