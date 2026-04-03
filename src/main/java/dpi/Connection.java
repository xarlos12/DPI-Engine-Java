package dpi;

/**
 * Represents a tracked network connection (flow).
 * 
 * Port of the Connection struct from types.h
 * 
 * Tracks connection state, classification, packet/byte counts,
 * and TCP handshake flags.
 */
public class Connection {

    /** Connection state machine. */
    public enum State {
        NEW,
        ESTABLISHED,
        CLASSIFIED,
        BLOCKED,
        CLOSED
    }

    /** Packet action decision. */
    public enum Action {
        FORWARD,
        DROP
    }

    // --- Identity ---
    public FiveTuple tuple;

    // --- State ---
    public State state = State.NEW;
    public Action action = Action.FORWARD;

    // --- Classification ---
    public AppType appType = AppType.UNKNOWN;
    public String sni = "";

    // --- Statistics ---
    public long packetsIn = 0;
    public long packetsOut = 0;
    public long bytesIn = 0;
    public long bytesOut = 0;

    // --- Timestamps ---
    public long firstSeenMs = System.currentTimeMillis();
    public long lastSeenMs = firstSeenMs;

    // --- TCP state tracking ---
    public boolean synSeen = false;
    public boolean synAckSeen = false;
    public boolean finSeen = false;

    public Connection() {
    }

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
    }

    /** Total packets in both directions. */
    public long totalPackets() {
        return packetsIn + packetsOut;
    }

    /** Total bytes in both directions. */
    public long totalBytes() {
        return bytesIn + bytesOut;
    }

    @Override
    public String toString() {
        return String.format("%s [%s] app=%s sni=%s pkts=%d bytes=%d",
                tuple, state, appType, sni, totalPackets(), totalBytes());
    }
}
