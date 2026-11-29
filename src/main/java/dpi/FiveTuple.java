package dpi;

import java.util.Objects;

/**
 * Five-Tuple: Uniquely identifies a network connection/flow.
 * Fields: (srcIp, dstIp, srcPort, dstPort, protocol)
 *
 * Phase 0 fix: Symmetric flow identity — the key is always normalised so that
 * (A→B) and (B→A) produce the same canonical key.  A direction flag records
 * which endpoint is the "lower" one so callers can still count in-/out-bytes.
 */
public class FiveTuple {
    public int srcIp;
    public int dstIp;
    public int srcPort; // 0-65535
    public int dstPort; // 0-65535
    public int protocol; // TCP=6, UDP=17

    // IPv6 support — when isIPv6 is true, use string-based IPs
    public boolean isIPv6 = false;
    public String srcIpStr; // set for IPv6
    public String dstIpStr; // set for IPv6

    /**
     * When true, the original packet direction was (loIp,loPort) → (hiIp,hiPort).
     * Set by {@link #canonical()} on the returned copy.
     */
    public boolean isForward = true;

    public FiveTuple() {}

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    /** Constructor for IPv6 flows. */
    public FiveTuple(String srcIpStr, String dstIpStr, int srcPort, int dstPort, int protocol) {
        this.srcIpStr = srcIpStr;
        this.dstIpStr = dstIpStr;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
        this.isIPv6 = true;
    }

    /**
     * Return the canonical (symmetric) form of this tuple.
     * Both client→server and server→client packets produce the same canonical key.
     * The returned tuple's {@code isForward} flag is true if no swap was needed.
     */
    public FiveTuple canonical() {
        FiveTuple c = new FiveTuple();
        c.protocol = this.protocol;
        c.isIPv6 = this.isIPv6;

        boolean swap;
        if (isIPv6) {
            int cmp = Objects.toString(srcIpStr, "").compareTo(Objects.toString(dstIpStr, ""));
            swap = cmp > 0 || (cmp == 0 && srcPort > dstPort);
            if (swap) {
                c.srcIpStr = this.dstIpStr;
                c.dstIpStr = this.srcIpStr;
                c.srcPort  = this.dstPort;
                c.dstPort  = this.srcPort;
            } else {
                c.srcIpStr = this.srcIpStr;
                c.dstIpStr = this.dstIpStr;
                c.srcPort  = this.srcPort;
                c.dstPort  = this.dstPort;
            }
        } else {
            // Compare as unsigned 32-bit integers
            long usrc = Integer.toUnsignedLong(srcIp);
            long udst = Integer.toUnsignedLong(dstIp);
            swap = usrc > udst || (usrc == udst && srcPort > dstPort);
            if (swap) {
                c.srcIp   = this.dstIp;
                c.dstIp   = this.srcIp;
                c.srcPort = this.dstPort;
                c.dstPort = this.srcPort;
            } else {
                c.srcIp   = this.srcIp;
                c.dstIp   = this.dstIp;
                c.srcPort = this.srcPort;
                c.dstPort = this.dstPort;
            }
        }
        c.isForward = !swap;
        return c;
    }

    /**
     * Create reverse tuple (for matching bidirectional flows).
     */
    public FiveTuple reverse() {
        if (isIPv6) {
            return new FiveTuple(dstIpStr, srcIpStr, dstPort, srcPort, protocol);
        }
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple)) return false;
        FiveTuple that = (FiveTuple) o;
        if (this.isIPv6 != that.isIPv6) return false;
        if (isIPv6) {
            return Objects.equals(srcIpStr, that.srcIpStr) &&
                   Objects.equals(dstIpStr, that.dstIpStr) &&
                   srcPort == that.srcPort &&
                   dstPort == that.dstPort &&
                   protocol == that.protocol;
        }
        return srcIp == that.srcIp &&
               dstIp == that.dstIp &&
               srcPort == that.srcPort &&
               dstPort == that.dstPort &&
               protocol == that.protocol;
    }

    @Override
    public int hashCode() {
        // Same hash combining strategy as C++ FiveTupleHash
        int h = 0;
        if (isIPv6) {
            h ^= Objects.hashCode(srcIpStr) + 0x9e3779b9 + (h << 6) + (h >>> 2);
            h ^= Objects.hashCode(dstIpStr) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        } else {
            h ^= Integer.hashCode(srcIp)  + 0x9e3779b9 + (h << 6) + (h >>> 2);
            h ^= Integer.hashCode(dstIp)  + 0x9e3779b9 + (h << 6) + (h >>> 2);
        }
        h ^= Integer.hashCode(srcPort)  + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstPort)  + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(protocol) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        return h;
    }

    static int mixHash(int hash, int seed) {
        int mixed = hash ^ seed;
        mixed ^= mixed >>> 16;
        mixed *= 0x7feb352d;
        mixed ^= mixed >>> 15;
        mixed *= 0x846ca68b;
        return mixed ^ (mixed >>> 16);
    }

    /**
     * Convert a 32-bit IP (stored little-endian per original code) to dotted string.
     */
    public static String ipToString(int ip) {
        return (ip & 0xFF) + "." +
               ((ip >> 8)  & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 24) & 0xFF);
    }

    /**
     * Parse a dotted-decimal IP string into a 32-bit int.
     */
    public static int parseIP(String ip) {
        int result = 0, octet = 0, shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        return result | (octet << shift);
    }

    /** Alias for ipToString. */
    public static String intToIp(int ip) { return ipToString(ip); }

    /** Alias for parseIP. */
    public static int ipToInt(String ip) { return parseIP(ip); }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?";
        if (isIPv6) {
            return "[" + srcIpStr + "]:" + srcPort + " -> [" + dstIpStr + "]:" + dstPort + " (" + proto + ")";
        }
        return ipToString(srcIp) + ":" + srcPort + " -> " +
               ipToString(dstIp) + ":" + dstPort + " (" + proto + ")";
    }
}
