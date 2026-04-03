package dpi;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for PacketParser — Ethernet/IPv4/IPv6/TCP/UDP parsing.
 */
class PacketParserTest {

    // ========== Valid IPv4 TCP packet ==========

    @Test
    void testParseValidIPv4TCP() {
        byte[] pkt = buildIPv4TCPPacket("192.168.1.1", "10.0.0.1", 12345, 80, new byte[] { 0x48, 0x45 }); // "HE"
        PacketParser.ParsedPacket parsed = PacketParser.parse(pkt, 100, 200);

        assertNotNull(parsed);
        assertTrue(parsed.hasIp);
        assertTrue(parsed.hasTcp);
        assertFalse(parsed.hasUdp);
        assertEquals(4, parsed.ipVersion);
        assertEquals("192.168.1.1", parsed.srcIp);
        assertEquals("10.0.0.1", parsed.destIp);
        assertEquals(12345, parsed.srcPort);
        assertEquals(80, parsed.destPort);
        assertEquals(6, parsed.protocol);
        assertEquals(100, parsed.timestampSec);
        assertEquals(200, parsed.timestampUsec);
    }

    @Test
    void testParseValidIPv4UDP() {
        byte[] pkt = buildIPv4UDPPacket("10.0.0.1", "8.8.8.8", 53, 53, new byte[12]);
        PacketParser.ParsedPacket parsed = PacketParser.parse(pkt);

        assertNotNull(parsed);
        assertTrue(parsed.hasIp);
        assertFalse(parsed.hasTcp);
        assertTrue(parsed.hasUdp);
        assertEquals(17, parsed.protocol);
    }

    // ========== Malformed packets ==========

    @Test
    void testParseTruncatedEthernet() {
        byte[] data = new byte[10]; // Too short for Ethernet header
        assertNull(PacketParser.parse(data));
    }

    @Test
    void testParseTruncatedIP() {
        byte[] data = new byte[20]; // Ethernet header but truncated IP
        data[12] = 0x08; // EtherType IPv4
        data[13] = 0x00;
        assertNull(PacketParser.parse(data));
    }

    @Test
    void testParseNonIPPacket() {
        byte[] data = new byte[14]; // ARP
        data[12] = 0x08;
        data[13] = 0x06; // EtherType ARP
        PacketParser.ParsedPacket parsed = PacketParser.parse(data);
        assertNotNull(parsed);
        assertFalse(parsed.hasIp); // ARP is not parsed as IP
    }

    // ========== IPv6 parsing ==========

    @Test
    void testParseIPv6TCP() {
        byte[] pkt = buildIPv6TCPPacket("2001:db8::1", "2001:db8::2", 1234, 443);
        PacketParser.ParsedPacket parsed = PacketParser.parse(pkt);

        assertNotNull(parsed);
        assertTrue(parsed.hasIp);
        assertTrue(parsed.isIPv6);
        assertTrue(parsed.hasTcp);
        assertEquals(6, parsed.ipVersion);
        assertEquals(1234, parsed.srcPort);
        assertEquals(443, parsed.destPort);
        assertEquals(6, parsed.protocol); // TCP
    }

    @Test
    void testParseIPv6_tooShort() {
        byte[] data = new byte[30]; // Too short for Ethernet + IPv6
        data[12] = (byte) 0x86;
        data[13] = (byte) 0xDD; // EtherType IPv6
        data[14] = 0x60; // Version 6
        assertNull(PacketParser.parse(data));
    }

    // ========== Helper: IP bytes to string ==========

    @Test
    void testIpBytesToString() {
        byte[] data = { (byte) 192, (byte) 168, 1, 100 };
        String ip = PacketParser.ipBytesToString(data, 0);
        assertEquals("192.168.1.100", ip);
    }

    @Test
    void testIpv6BytesToString() {
        byte[] data = new byte[16];
        data[0] = 0x20;
        data[1] = 0x01;
        data[2] = 0x0d;
        data[3] = (byte) 0xb8;
        // rest are zeros
        String ipv6 = PacketParser.ipv6BytesToString(data, 0);
        assertNotNull(ipv6);
        assertTrue(ipv6.startsWith("2001:db8:"));
    }

    // ========== Helper: protocol / TCP flags to string ==========

    @Test
    void testProtocolToString() {
        assertEquals("TCP", PacketParser.protocolToString(6));
        assertEquals("UDP", PacketParser.protocolToString(17));
        assertEquals("ICMP", PacketParser.protocolToString(1));
        assertTrue(PacketParser.protocolToString(99).contains("99"));
    }

    @Test
    void testTcpFlagsToString() {
        assertEquals("SYN", PacketParser.tcpFlagsToString(0x02).trim());
        assertTrue(PacketParser.tcpFlagsToString(0x12).contains("SYN"));
        assertTrue(PacketParser.tcpFlagsToString(0x12).contains("ACK"));
        assertEquals("none", PacketParser.tcpFlagsToString(0x00));
    }

    // ========== MAC address ==========

    @Test
    void testMacToString() {
        byte[] data = { (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE, (byte) 0xFF };
        assertEquals("aa:bb:cc:dd:ee:ff", PacketParser.macToString(data, 0));
    }

    // ========== Convenience overload ==========

    @Test
    void testParseWithoutTimestamps() {
        byte[] pkt = buildIPv4TCPPacket("1.2.3.4", "5.6.7.8", 100, 200, new byte[0]);
        PacketParser.ParsedPacket parsed = PacketParser.parse(pkt);
        assertNotNull(parsed);
        assertEquals(0, parsed.timestampSec);
    }

    // ========== Packet Builder Helpers ==========

    private static byte[] buildIPv4TCPPacket(String srcIp, String dstIp,
            int srcPort, int dstPort, byte[] payload) {
        int ethLen = 14;
        int ipLen = 20;
        int tcpLen = 20;
        int total = ethLen + ipLen + tcpLen + payload.length;
        byte[] pkt = new byte[total];

        // Ethernet: dst(6) + src(6) + type(2)
        pkt[12] = 0x08;
        pkt[13] = 0x00; // IPv4

        // IPv4
        int ipOff = 14;
        pkt[ipOff] = 0x45; // Version 4, IHL 5
        pkt[ipOff + 2] = (byte) ((ipLen + tcpLen + payload.length) >> 8);
        pkt[ipOff + 3] = (byte) (ipLen + tcpLen + payload.length);
        pkt[ipOff + 8] = 64; // TTL
        pkt[ipOff + 9] = 6; // Protocol: TCP

        writeIP(pkt, ipOff + 12, srcIp);
        writeIP(pkt, ipOff + 16, dstIp);

        // TCP
        int tcpOff = ipOff + ipLen;
        writeUint16BE(pkt, tcpOff, srcPort);
        writeUint16BE(pkt, tcpOff + 2, dstPort);
        pkt[tcpOff + 12] = 0x50; // Data offset = 5 (20 bytes)
        pkt[tcpOff + 13] = 0x02; // SYN flag

        // Payload
        System.arraycopy(payload, 0, pkt, tcpOff + tcpLen, payload.length);
        return pkt;
    }

    private static byte[] buildIPv4UDPPacket(String srcIp, String dstIp,
            int srcPort, int dstPort, byte[] payload) {
        int ethLen = 14;
        int ipLen = 20;
        int udpLen = 8;
        int total = ethLen + ipLen + udpLen + payload.length;
        byte[] pkt = new byte[total];

        pkt[12] = 0x08;
        pkt[13] = 0x00;

        int ipOff = 14;
        pkt[ipOff] = 0x45;
        pkt[ipOff + 8] = 64;
        pkt[ipOff + 9] = 17; // UDP

        writeIP(pkt, ipOff + 12, srcIp);
        writeIP(pkt, ipOff + 16, dstIp);

        int udpOff = ipOff + ipLen;
        writeUint16BE(pkt, udpOff, srcPort);
        writeUint16BE(pkt, udpOff + 2, dstPort);
        writeUint16BE(pkt, udpOff + 4, udpLen + payload.length);

        System.arraycopy(payload, 0, pkt, udpOff + udpLen, payload.length);
        return pkt;
    }

    private static byte[] buildIPv6TCPPacket(String srcIp, String dstIp,
            int srcPort, int dstPort) {
        int ethLen = 14;
        int ipv6Len = 40;
        int tcpLen = 20;
        int total = ethLen + ipv6Len + tcpLen;
        byte[] pkt = new byte[total];

        // Ethernet: type IPv6
        pkt[12] = (byte) 0x86;
        pkt[13] = (byte) 0xDD;

        // IPv6 header
        int off = 14;
        pkt[off] = 0x60; // Version 6
        writeUint16BE(pkt, off + 4, tcpLen); // Payload length
        pkt[off + 6] = 6; // Next header: TCP
        pkt[off + 7] = 64; // Hop limit

        // Parse IPv6 addresses into bytes
        writeIPv6(pkt, off + 8, srcIp);
        writeIPv6(pkt, off + 24, dstIp);

        // TCP
        int tcpOff = off + ipv6Len;
        writeUint16BE(pkt, tcpOff, srcPort);
        writeUint16BE(pkt, tcpOff + 2, dstPort);
        pkt[tcpOff + 12] = 0x50; // Data offset = 5
        pkt[tcpOff + 13] = 0x02; // SYN

        return pkt;
    }

    private static void writeIP(byte[] data, int offset, String ip) {
        String[] parts = ip.split("\\.");
        for (int i = 0; i < 4; i++) {
            data[offset + i] = (byte) Integer.parseInt(parts[i]);
        }
    }

    private static void writeIPv6(byte[] data, int offset, String ip) {
        // Simple parser for abbreviated IPv6 like "2001:db8::1"
        String full = expandIPv6(ip);
        String[] groups = full.split(":");
        for (int i = 0; i < 8; i++) {
            int val = Integer.parseInt(groups[i], 16);
            data[offset + i * 2] = (byte) ((val >> 8) & 0xFF);
            data[offset + i * 2 + 1] = (byte) (val & 0xFF);
        }
    }

    private static String expandIPv6(String ip) {
        if (ip.contains("::")) {
            String[] halves = ip.split("::", -1);
            String[] left = halves[0].isEmpty() ? new String[0] : halves[0].split(":");
            String[] right = halves.length > 1 && !halves[1].isEmpty() ? halves[1].split(":") : new String[0];
            int missing = 8 - left.length - right.length;
            StringBuilder sb = new StringBuilder();
            for (String s : left) {
                if (sb.length() > 0)
                    sb.append(":");
                sb.append(s);
            }
            for (int i = 0; i < missing; i++) {
                if (sb.length() > 0)
                    sb.append(":");
                sb.append("0");
            }
            for (String s : right) {
                sb.append(":").append(s);
            }
            return sb.toString();
        }
        return ip;
    }

    private static void writeUint16BE(byte[] data, int offset, int value) {
        data[offset] = (byte) ((value >> 8) & 0xFF);
        data[offset + 1] = (byte) (value & 0xFF);
    }
}
