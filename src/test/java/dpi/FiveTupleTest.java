package dpi;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for FiveTuple — equals, hashCode, IP parsing, IPv6 support.
 */
class FiveTupleTest {

    // ========== IPv4 parseIP / ipToString round-trip ==========

    @Test
    void testParseIPRoundTrip() {
        String ip = "192.168.1.100";
        int parsed = FiveTuple.parseIP(ip);
        String back = FiveTuple.ipToString(parsed);
        assertEquals(ip, back);
    }

    @Test
    void testParseIPZero() {
        String ip = "0.0.0.0";
        assertEquals(ip, FiveTuple.ipToString(FiveTuple.parseIP(ip)));
    }

    @Test
    void testParseIPMax() {
        String ip = "255.255.255.255";
        assertEquals(ip, FiveTuple.ipToString(FiveTuple.parseIP(ip)));
    }

    @Test
    void testIpToIntAlias() {
        int a = FiveTuple.parseIP("10.0.0.1");
        int b = FiveTuple.ipToInt("10.0.0.1");
        assertEquals(a, b);
    }

    @Test
    void testIntToIpAlias() {
        int ip = FiveTuple.parseIP("172.16.0.1");
        assertEquals(FiveTuple.ipToString(ip), FiveTuple.intToIp(ip));
    }

    // ========== equals / hashCode ==========

    @Test
    void testEqualsIdentical() {
        FiveTuple a = new FiveTuple(1, 2, 80, 443, 6);
        FiveTuple b = new FiveTuple(1, 2, 80, 443, 6);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    void testEqualsDifferentPort() {
        FiveTuple a = new FiveTuple(1, 2, 80, 443, 6);
        FiveTuple b = new FiveTuple(1, 2, 80, 8080, 6);
        assertNotEquals(a, b);
    }

    @Test
    void testEqualsDifferentProtocol() {
        FiveTuple a = new FiveTuple(1, 2, 80, 443, 6);
        FiveTuple b = new FiveTuple(1, 2, 80, 443, 17);
        assertNotEquals(a, b);
    }

    @Test
    void testEqualsNull() {
        FiveTuple a = new FiveTuple(1, 2, 80, 443, 6);
        assertNotEquals(null, a);
    }

    @Test
    void testEqualsDifferentType() {
        FiveTuple a = new FiveTuple(1, 2, 80, 443, 6);
        assertNotEquals("not a tuple", a);
    }

    // ========== reverse ==========

    @Test
    void testReverse() {
        FiveTuple original = new FiveTuple(
                FiveTuple.parseIP("192.168.1.1"),
                FiveTuple.parseIP("10.0.0.1"),
                12345, 80, 6);
        FiveTuple reversed = original.reverse();

        assertEquals(original.srcIp, reversed.dstIp);
        assertEquals(original.dstIp, reversed.srcIp);
        assertEquals(original.srcPort, reversed.dstPort);
        assertEquals(original.dstPort, reversed.srcPort);
        assertEquals(original.protocol, reversed.protocol);
    }

    @Test
    void testDoubleReverseEqualsOriginal() {
        FiveTuple original = new FiveTuple(100, 200, 1234, 5678, 17);
        assertEquals(original, original.reverse().reverse());
    }

    // ========== toString ==========

    @Test
    void testToStringFormat() {
        FiveTuple t = new FiveTuple(
                FiveTuple.parseIP("10.0.0.1"),
                FiveTuple.parseIP("10.0.0.2"),
                1234, 80, 6);
        String s = t.toString();
        assertTrue(s.contains("10.0.0.1"));
        assertTrue(s.contains("10.0.0.2"));
        assertTrue(s.contains("1234"));
        assertTrue(s.contains("80"));
        assertTrue(s.contains("TCP"));
    }

    // ========== IPv6 support ==========

    @Test
    void testIPv6Constructor() {
        FiveTuple t = new FiveTuple("2001:db8::1", "2001:db8::2", 1234, 443, 6);
        assertTrue(t.isIPv6);
        assertEquals("2001:db8::1", t.srcIpStr);
        assertEquals("2001:db8::2", t.dstIpStr);
    }

    @Test
    void testIPv6Equals() {
        FiveTuple a = new FiveTuple("::1", "::2", 80, 443, 6);
        FiveTuple b = new FiveTuple("::1", "::2", 80, 443, 6);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
    }

    @Test
    void testIPv6NotEqualToIPv4() {
        FiveTuple ipv4 = new FiveTuple(1, 2, 80, 443, 6);
        FiveTuple ipv6 = new FiveTuple("::1", "::2", 80, 443, 6);
        assertNotEquals(ipv4, ipv6);
    }

    @Test
    void testIPv6Reverse() {
        FiveTuple t = new FiveTuple("2001:db8::1", "2001:db8::2", 1234, 443, 6);
        FiveTuple rev = t.reverse();
        assertTrue(rev.isIPv6);
        assertEquals("2001:db8::2", rev.srcIpStr);
        assertEquals("2001:db8::1", rev.dstIpStr);
        assertEquals(443, rev.srcPort);
        assertEquals(1234, rev.dstPort);
    }

    @Test
    void testIPv6ToString() {
        FiveTuple t = new FiveTuple("2001:db8::1", "2001:db8::2", 1234, 443, 6);
        String s = t.toString();
        assertTrue(s.contains("2001:db8::1"));
        assertTrue(s.contains("2001:db8::2"));
        assertTrue(s.contains("["));
    }

    // ========== Default constructor ==========

    @Test
    void testDefaultConstructor() {
        FiveTuple t = new FiveTuple();
        assertEquals(0, t.srcIp);
        assertEquals(0, t.dstIp);
        assertEquals(0, t.srcPort);
        assertEquals(0, t.dstPort);
        assertEquals(0, t.protocol);
        assertFalse(t.isIPv6);
    }
}
