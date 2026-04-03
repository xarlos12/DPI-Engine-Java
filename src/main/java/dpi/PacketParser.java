package dpi;

/**
 * Parses raw network packet bytes into structured fields.
 * Handles Ethernet, IPv4, TCP, and UDP protocol headers.
 *
 * Port of packet_parser.h/.cpp from C++.
 */
public class PacketParser {

    // Protocol numbers
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    // EtherType values
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP = 0x0806;

    // TCP Flag constants
    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    /**
     * Parsed packet result — all fields extracted from raw bytes.
     */
    public static class ParsedPacket {
        // Timestamps
        public int timestampSec;
        public int timestampUsec;

        // Ethernet layer
        public String srcMac;
        public String destMac;
        public int etherType;

        // IP layer
        public boolean hasIp = false;
        public int ipVersion;
        public String srcIp;
        public String destIp;
        public int protocol; // TCP=6, UDP=17, ICMP=1
        public int ttl;

        // Transport layer
        public boolean hasTcp = false;
        public boolean hasUdp = false;
        public int srcPort;
        public int destPort;

        // TCP-specific
        public int tcpFlags;
        public long seqNumber;
        public long ackNumber;

        // Payload
        public int payloadLength;
        public int payloadOffset; // offset into original data where payload starts

        // IPv6
        public boolean isIPv6 = false;
    }

    // Mutable offset holder (Java doesn't have pass-by-reference for primitives)
    private static class Offset {
        int value;

        Offset(int v) {
            this.value = v;
        }
    }

    /** Convenience overload — parse without timestamps. */
    public static ParsedPacket parse(byte[] data) {
        return parse(data, 0, 0);
    }

    /**
     * Parse a raw packet and fill in a ParsedPacket.
     * 
     * @param data   the raw packet bytes
     * @param tsSec  timestamp seconds from PCAP header
     * @param tsUsec timestamp microseconds from PCAP header
     * @return ParsedPacket, or null if parsing fails
     */
    public static ParsedPacket parse(byte[] data, int tsSec, int tsUsec) {
        ParsedPacket parsed = new ParsedPacket();
        parsed.timestampSec = tsSec;
        parsed.timestampUsec = tsUsec;

        int len = data.length;
        Offset offset = new Offset(0);

        // Parse Ethernet header
        if (!parseEthernet(data, len, parsed, offset)) {
            return null;
        }

        // Parse IP layer
        if (parsed.etherType == ETHERTYPE_IPV4) {
            if (!parseIPv4(data, len, parsed, offset)) {
                return null;
            }
        } else if (parsed.etherType == ETHERTYPE_IPV6) {
            if (!parseIPv6(data, len, parsed, offset)) {
                return null;
            }
        }

        // Parse transport layer (works for both IPv4 and IPv6)
        if (parsed.hasIp) {
            if (parsed.protocol == PROTO_TCP) {
                if (!parseTCP(data, len, parsed, offset)) {
                    return null;
                }
            } else if (parsed.protocol == PROTO_UDP) {
                if (!parseUDP(data, len, parsed, offset)) {
                    return null;
                }
            }
        }

        // Set payload info
        if (offset.value < len) {
            parsed.payloadLength = len - offset.value;
            parsed.payloadOffset = offset.value;
        } else {
            parsed.payloadLength = 0;
            parsed.payloadOffset = len;
        }

        return parsed;
    }

    // ==================== Ethernet ====================

    private static boolean parseEthernet(byte[] data, int len, ParsedPacket parsed, Offset offset) {
        final int ETH_HEADER_LEN = 14;
        if (len < ETH_HEADER_LEN)
            return false;

        // Destination MAC (bytes 0-5)
        parsed.destMac = macToString(data, 0);

        // Source MAC (bytes 6-11)
        parsed.srcMac = macToString(data, 6);

        // EtherType (bytes 12-13, big-endian)
        parsed.etherType = readUint16BE(data, 12);

        offset.value = ETH_HEADER_LEN;
        return true;
    }

    // ==================== IPv4 ====================

    private static boolean parseIPv4(byte[] data, int len, ParsedPacket parsed, Offset offset) {
        final int MIN_IP_HEADER_LEN = 20;
        if (len < offset.value + MIN_IP_HEADER_LEN)
            return false;

        int off = offset.value;

        // First byte: version (4 bits) + IHL (4 bits)
        int versionIhl = data[off] & 0xFF;
        parsed.ipVersion = (versionIhl >> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;

        if (parsed.ipVersion != 4)
            return false;

        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < offset.value + ipHeaderLen)
            return false;

        // TTL (byte 8) and Protocol (byte 9)
        parsed.ttl = data[off + 8] & 0xFF;
        parsed.protocol = data[off + 9] & 0xFF;

        // Source IP (bytes 12-15) — stored in network byte order
        int srcIpRaw = readInt(data, off + 12);
        parsed.srcIp = ipBytesToString(data, off + 12);

        // Destination IP (bytes 16-19)
        int destIpRaw = readInt(data, off + 16);
        parsed.destIp = ipBytesToString(data, off + 16);

        parsed.hasIp = true;
        offset.value += ipHeaderLen;
        return true;
    }

    // ==================== IPv6 ====================

    private static boolean parseIPv6(byte[] data, int len, ParsedPacket parsed, Offset offset) {
        final int IPV6_HEADER_LEN = 40;
        if (len < offset.value + IPV6_HEADER_LEN)
            return false;

        int off = offset.value;

        // Version (upper 4 bits of first byte)
        int version = (data[off] & 0xFF) >> 4;
        if (version != 6)
            return false;

        parsed.ipVersion = 6;
        parsed.isIPv6 = true;

        // Payload length (bytes 4-5)
        int payloadLen = readUint16BE(data, off + 4);

        // Next Header (byte 6) — equivalent of IPv4 protocol
        int nextHeader = data[off + 6] & 0xFF;

        // Hop Limit (byte 7)
        parsed.ttl = data[off + 7] & 0xFF;

        // Source address (bytes 8-23, 128 bits)
        parsed.srcIp = ipv6BytesToString(data, off + 8);

        // Destination address (bytes 24-39, 128 bits)
        parsed.destIp = ipv6BytesToString(data, off + 24);

        offset.value += IPV6_HEADER_LEN;

        // Skip known extension headers to find the transport protocol
        parsed.protocol = skipExtensionHeaders(data, len, nextHeader, offset);

        parsed.hasIp = true;
        return true;
    }

    /**
     * Skip IPv6 extension headers until we find TCP/UDP/ICMPv6 or run out of data.
     * Returns the final protocol number.
     */
    private static int skipExtensionHeaders(byte[] data, int len, int nextHeader, Offset offset) {
        // Extension header types that can be skipped
        while (true) {
            switch (nextHeader) {
                case 0: // Hop-by-Hop
                case 43: // Routing
                case 60: // Destination Options
                case 135: // Mobility
                    if (offset.value + 2 > len)
                        return nextHeader;
                    int extLen = (data[offset.value + 1] & 0xFF) * 8 + 8;
                    nextHeader = data[offset.value] & 0xFF;
                    offset.value += extLen;
                    break;
                case 44: // Fragment
                    if (offset.value + 8 > len)
                        return nextHeader;
                    nextHeader = data[offset.value] & 0xFF;
                    offset.value += 8;
                    break;
                default:
                    // TCP(6), UDP(17), ICMPv6(58), or unknown — stop
                    return nextHeader;
            }
        }
    }

    // ==================== TCP ====================

    private static boolean parseTCP(byte[] data, int len, ParsedPacket parsed, Offset offset) {
        final int MIN_TCP_HEADER_LEN = 20;
        if (len < offset.value + MIN_TCP_HEADER_LEN)
            return false;

        int off = offset.value;

        // Source port (bytes 0-1)
        parsed.srcPort = readUint16BE(data, off);

        // Destination port (bytes 2-3)
        parsed.destPort = readUint16BE(data, off + 2);

        // Sequence number (bytes 4-7)
        parsed.seqNumber = readUint32BE(data, off + 4);

        // Ack number (bytes 8-11)
        parsed.ackNumber = readUint32BE(data, off + 8);

        // Data offset (upper 4 bits of byte 12)
        int dataOffset = (data[off + 12] & 0xFF) >> 4;
        int tcpHeaderLen = dataOffset * 4;

        // Flags (byte 13)
        parsed.tcpFlags = data[off + 13] & 0xFF;

        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < offset.value + tcpHeaderLen)
            return false;

        parsed.hasTcp = true;
        offset.value += tcpHeaderLen;
        return true;
    }

    // ==================== UDP ====================

    private static boolean parseUDP(byte[] data, int len, ParsedPacket parsed, Offset offset) {
        final int UDP_HEADER_LEN = 8;
        if (len < offset.value + UDP_HEADER_LEN)
            return false;

        int off = offset.value;

        // Source port (bytes 0-1)
        parsed.srcPort = readUint16BE(data, off);

        // Destination port (bytes 2-3)
        parsed.destPort = readUint16BE(data, off + 2);

        parsed.hasUdp = true;
        offset.value += UDP_HEADER_LEN;
        return true;
    }

    // ==================== Helpers ====================

    /**
     * Read a big-endian unsigned 16-bit value from a byte array.
     */
    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    /**
     * Read a big-endian unsigned 32-bit value from a byte array as a long.
     */
    public static long readUint32BE(byte[] data, int offset) {
        return ((long) (data[offset] & 0xFF) << 24) |
                ((long) (data[offset + 1] & 0xFF) << 16) |
                ((long) (data[offset + 2] & 0xFF) << 8) |
                (data[offset + 3] & 0xFF);
    }

    /**
     * Read 4 bytes as a raw int (for IP address storage, same byte order as in
     * packet).
     */
    private static int readInt(byte[] data, int offset) {
        return ((data[offset] & 0xFF)) |
                ((data[offset + 1] & 0xFF) << 8) |
                ((data[offset + 2] & 0xFF) << 16) |
                ((data[offset + 3] & 0xFF) << 24);
    }

    /**
     * Convert 6 bytes at given offset to MAC address string.
     */
    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0)
                sb.append(':');
            sb.append(String.format("%02x", data[offset + i] & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Convert 4 bytes at given offset to IP address string (network byte order).
     * Bytes are stored in big-endian in the packet, but we display as octets.
     */
    public static String ipBytesToString(byte[] data, int offset) {
        return (data[offset] & 0xFF) + "." +
                (data[offset + 1] & 0xFF) + "." +
                (data[offset + 2] & 0xFF) + "." +
                (data[offset + 3] & 0xFF);
    }

    /**
     * Convert 16 bytes at given offset to IPv6 address string (colon-hex,
     * compressed).
     */
    public static String ipv6BytesToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i > 0)
                sb.append(':');
            int word = readUint16BE(data, offset + i * 2);
            sb.append(String.format("%x", word));
        }
        return sb.toString();
    }

    /**
     * Convert protocol number to name.
     */
    public static String protocolToString(int protocol) {
        switch (protocol) {
            case PROTO_ICMP:
                return "ICMP";
            case PROTO_TCP:
                return "TCP";
            case PROTO_UDP:
                return "UDP";
            default:
                return "Unknown(" + protocol + ")";
        }
    }

    /**
     * Convert TCP flags byte to descriptive string.
     */
    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TCP_SYN) != 0)
            sb.append("SYN ");
        if ((flags & TCP_ACK) != 0)
            sb.append("ACK ");
        if ((flags & TCP_FIN) != 0)
            sb.append("FIN ");
        if ((flags & TCP_RST) != 0)
            sb.append("RST ");
        if ((flags & TCP_PSH) != 0)
            sb.append("PSH ");
        if ((flags & TCP_URG) != 0)
            sb.append("URG ");
        String result = sb.toString().trim();
        return result.isEmpty() ? "none" : result;
    }
}
