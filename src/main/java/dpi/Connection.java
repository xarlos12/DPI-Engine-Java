package dpi;

/**
 * Represents a tracked network connection (flow).
 *
 * Phase 0 addition: lastPacketForward flag used by ConnectionTracker
 * to attribute bytes to the correct direction.
 */
public class Connection {

    public enum State  { NEW, ESTABLISHED, CLASSIFIED, BLOCKED, CLOSED }
    public enum Action { FORWARD, DROP }

    // --- Identity (canonical tuple) ---
    public FiveTuple tuple;

    // --- State ---
    public State  state  = State.NEW;
    public Action action = Action.FORWARD;

    // --- Classification ---
    public AppType appType = AppType.UNKNOWN;
    public String  sni     = "";

    // --- Statistics ---
    public long packetsIn  = 0;
    public long packetsOut = 0;
    public long bytesIn    = 0;
    public long bytesOut   = 0;

    // --- Timestamps (wall-clock ms) ---
    public long firstSeenMs = System.currentTimeMillis();
    public long lastSeenMs  = firstSeenMs;

    // --- PCAP timestamps (seconds) ---
    public long firstTsSec  = 0;
    public long lastTsSec   = 0;

    // --- TCP state tracking ---
    public boolean synSeen    = false;
    public boolean synAckSeen = false;
    public boolean finSeen    = false;

    /**
     * Set by ConnectionTracker per packet to indicate which direction this
     * packet arrived from.  Not persistent state — overwritten each packet.
     */
    public transient boolean lastPacketForward = true;

    // --- Block reason (for AnalysisResult) ---
    public String blockReason = null;

    // --- Flow ID (assigned at result-build time) ---
    public int flowId = 0;

    public Connection() {}

    public Connection(FiveTuple tuple) { this.tuple = tuple; }

    public long totalPackets() { return packetsIn + packetsOut; }
    public long totalBytes()   { return bytesIn + bytesOut; }

    @Override
    public String toString() {
        return String.format("%s [%s] app=%s sni=%s pkts=%d bytes=%d",
                tuple, state, appType, sni, totalPackets(), totalBytes());
    }
}
