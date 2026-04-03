package dpi;

import java.util.Objects;

/**
 * Five-Tuple: Uniquely identifies a network connection/flow.
 * Fields: (srcIp, dstIp, srcPort, dstPort, protocol)
 *
 * Note: Java has no unsigned types. We store IPs as int (32-bit)
 * and ports as int (using only lower 16 bits). Protocol is stored as int
 * (using only lower 8 bits). All comparisons work correctly with signed types
 * since we compare for equality, not ordering.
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

    public FiveTuple() {
    }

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
        if (this == o)
            return true;
        if (!(o instanceof FiveTuple))
            return false;
        FiveTuple that = (FiveTuple) o;
        if (this.isIPv6 != that.isIPv6)
            return false;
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
            h ^= Integer.hashCode(srcIp) + 0x9e3779b9 + (h << 6) + (h >>> 2);
            h ^= Integer.hashCode(dstIp) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        }
        h ^= Integer.hashCode(srcPort) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(dstPort) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        h ^= Integer.hashCode(protocol) + 0x9e3779b9 + (h << 6) + (h >>> 2);
        return h;
    }

    /**
     * Convert a 32-bit IP (in network/little-endian stored form) to a dotted
     * string.
     * Matches the C++ ipToString which extracts bytes from low to high.
     */
    public static String ipToString(int ip) {
        return (ip & 0xFF) + "." +
                ((ip >> 8) & 0xFF) + "." +
                ((ip >> 16) & 0xFF) + "." +
                ((ip >> 24) & 0xFF);
    }

    /**
     * Parse a dotted-decimal IP string into a 32-bit int.
     * Stores in the same byte order as the C++ version (first octet in lowest
     * byte).
     */
    public static int parseIP(String ip) {
        int result = 0;
        int octet = 0;
        int shift = 0;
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

    /** Alias for ipToString (used by modular components). */
    public static String intToIp(int ip) {
        return ipToString(ip);
    }

    /** Alias for parseIP (used by modular components). */
    public static int ipToInt(String ip) {
        return parseIP(ip);
    }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?";
        if (isIPv6) {
            return "[" + srcIpStr + "]:" + srcPort + " -> " +
                    "[" + dstIpStr + "]:" + dstPort + " (" + proto + ")";
        }
        return ipToString(srcIp) + ":" + srcPort + " -> " +
                ipToString(dstIp) + ":" + dstPort + " (" + proto + ")";
    }
}
