package dpi;

import org.junit.jupiter.api.Test;
import java.util.Optional;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for SNIExtractor — TLS SNI, HTTP Host, DNS query, QUIC.
 */
class SNIExtractorTest {

    // ========== TLS Client Hello / SNI ==========

    @Test
    void testIsTLSClientHello() {
        byte[] clientHello = buildMinimalClientHello("example.com");
        assertTrue(SNIExtractor.isTLSClientHello(clientHello, 0, clientHello.length));
    }

    @Test
    void testNotTLSClientHello_wrongContentType() {
        byte[] data = { 0x15, 0x03, 0x01, 0x00, 0x10, 0x01 };
        assertFalse(SNIExtractor.isTLSClientHello(data, 0, data.length));
    }

    @Test
    void testNotTLSClientHello_tooShort() {
        byte[] data = { 0x16, 0x03 };
        assertFalse(SNIExtractor.isTLSClientHello(data, 0, data.length));
    }

    @Test
    void testExtractSNI() {
        byte[] clientHello = buildMinimalClientHello("www.example.com");
        Optional<String> sni = SNIExtractor.extractSNI(clientHello, 0, clientHello.length);
        assertTrue(sni.isPresent());
        assertEquals("www.example.com", sni.get());
    }

    @Test
    void testExtractSNI_empty() {
        byte[] data = { 0x15, 0x03, 0x01, 0x00, 0x01, 0x00 };
        Optional<String> sni = SNIExtractor.extractSNI(data, 0, data.length);
        assertFalse(sni.isPresent());
    }

    @Test
    void testExtractSNI_convenientOverload() {
        byte[] clientHello = buildMinimalClientHello("test.com");
        Optional<String> sni = SNIExtractor.extractSNI(clientHello);
        assertTrue(sni.isPresent());
        assertEquals("test.com", sni.get());
    }

    // ========== HTTP Host extraction ==========

    @Test
    void testIsHTTPRequest_GET() {
        byte[] data = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes();
        assertTrue(SNIExtractor.isHTTPRequest(data, 0, data.length));
    }

    @Test
    void testIsHTTPRequest_POST() {
        byte[] data = "POST /api HTTP/1.1\r\nHost: api.example.com\r\n\r\n".getBytes();
        assertTrue(SNIExtractor.isHTTPRequest(data, 0, data.length));
    }

    @Test
    void testIsHTTPRequest_notHTTP() {
        byte[] data = "SOMETHING ELSE\r\n".getBytes();
        assertFalse(SNIExtractor.isHTTPRequest(data, 0, data.length));
    }

    @Test
    void testExtractHTTPHost() {
        byte[] data = "GET / HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n".getBytes();
        Optional<String> host = SNIExtractor.extractHTTPHost(data, 0, data.length);
        assertTrue(host.isPresent());
        assertEquals("www.example.com", host.get());
    }

    @Test
    void testExtractHTTPHost_withPort() {
        byte[] data = "GET / HTTP/1.1\r\nHost: www.example.com:8080\r\n\r\n".getBytes();
        Optional<String> host = SNIExtractor.extractHTTPHost(data, 0, data.length);
        assertTrue(host.isPresent());
        assertEquals("www.example.com", host.get()); // port stripped
    }

    @Test
    void testExtractHTTPHost_caseInsensitive() {
        byte[] data = "GET / HTTP/1.1\r\nhOsT: case-test.com\r\n\r\n".getBytes();
        Optional<String> host = SNIExtractor.extractHTTPHost(data, 0, data.length);
        assertTrue(host.isPresent());
        assertEquals("case-test.com", host.get());
    }

    @Test
    void testExtractHTTPHost_notHTTP() {
        byte[] data = "RANDOM DATA HERE".getBytes();
        Optional<String> host = SNIExtractor.extractHTTPHost(data, 0, data.length);
        assertFalse(host.isPresent());
    }

    // ========== DNS query extraction ==========

    @Test
    void testIsDNSQuery() {
        byte[] dns = buildDNSQuery("example.com");
        assertTrue(SNIExtractor.isDNSQuery(dns, 0, dns.length));
    }

    @Test
    void testIsDNSQuery_response() {
        byte[] dns = buildDNSQuery("example.com");
        dns[2] = (byte) 0x80; // Set QR bit to 1 (response)
        assertFalse(SNIExtractor.isDNSQuery(dns, 0, dns.length));
    }

    @Test
    void testIsDNSQuery_tooShort() {
        byte[] data = { 0x00, 0x01 };
        assertFalse(SNIExtractor.isDNSQuery(data, 0, data.length));
    }

    @Test
    void testExtractDNSQuery() {
        byte[] dns = buildDNSQuery("example.com");
        Optional<String> domain = SNIExtractor.extractDNSQuery(dns, 0, dns.length);
        assertTrue(domain.isPresent());
        assertEquals("example.com", domain.get());
    }

    @Test
    void testExtractDNSQuery_subdomain() {
        byte[] dns = buildDNSQuery("www.sub.example.com");
        Optional<String> domain = SNIExtractor.extractDNSQuery(dns, 0, dns.length);
        assertTrue(domain.isPresent());
        assertEquals("www.sub.example.com", domain.get());
    }

    @Test
    void testExtractDNSQuery_notDNS() {
        byte[] data = new byte[20]; // zeros — QR=0 but QDCOUNT=0
        Optional<String> domain = SNIExtractor.extractDNSQuery(data, 0, data.length);
        assertFalse(domain.isPresent());
    }

    // ========== QUIC detection ==========

    @Test
    void testIsQUICInitial_notPort443() {
        byte[] data = new byte[10];
        data[0] = (byte) 0xC0; // Long header + fixed bit
        assertFalse(SNIExtractor.isQUICInitial(data, 0, data.length, 80));
    }

    @Test
    void testIsQUICInitial_tooShort() {
        byte[] data = { (byte) 0xC0, 0x00 };
        assertFalse(SNIExtractor.isQUICInitial(data, 0, data.length, 443));
    }

    @Test
    void testIsQUICInitial_validHeader() {
        byte[] data = new byte[10];
        data[0] = (byte) 0xC0; // Long header (0x80) + fixed bit (0x40) + type 0b00 (Initial)
        data[1] = 0x00;
        data[2] = 0x00;
        data[3] = 0x00;
        data[4] = 0x01; // Version 1
        assertTrue(SNIExtractor.isQUICInitial(data, 0, data.length, 443));
    }

    @Test
    void testIsQUICInitial_versionNegotiation() {
        byte[] data = new byte[10];
        data[0] = (byte) 0xC0;
        data[1] = 0x00;
        data[2] = 0x00;
        data[3] = 0x00;
        data[4] = 0x00; // Version 0
        assertFalse(SNIExtractor.isQUICInitial(data, 0, data.length, 443));
    }

    @Test
    void testIsQUICInitial_shortHeader() {
        byte[] data = new byte[10];
        data[0] = 0x40; // Short header (no QUIC_LONG_HEADER_FORM)
        assertFalse(SNIExtractor.isQUICInitial(data, 0, data.length, 443));
    }

    // ========== Helpers to build test data ==========

    /**
     * Build a minimal TLS Client Hello with the given SNI.
     */
    private static byte[] buildMinimalClientHello(String sni) {
        byte[] sniBytes = sni.getBytes();

        // SNI Extension: type(2) + length(2) + list_length(2) + type(1) +
        // name_length(2) + name
        int sniExtLen = 5 + sniBytes.length;
        int extensionsLen = 4 + sniExtLen; // ext_type(2) + ext_len(2) + sniExtLen

        // Client Hello body after handshake header:
        // version(2) + random(32) + session_id_len(1) + cipher_suites_len(2) +
        // minimal_suite(2) + comp_methods_len(1) + comp_method(1) + extensions_len(2)
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLen;

        // Handshake: type(1) + length(3)
        int handshakeLen = 1 + 3 + bodyLen;

        // TLS Record: type(1) + version(2) + length(2) + handshake
        int totalLen = 5 + handshakeLen;

        byte[] data = new byte[totalLen];
        int pos = 0;

        // TLS Record Header
        data[pos++] = 0x16; // Content type: Handshake
        data[pos++] = 0x03; // TLS version major
        data[pos++] = 0x01; // TLS version minor (TLS 1.0 for record layer)
        writeUint16BE(data, pos, handshakeLen);
        pos += 2;

        // Handshake Header
        data[pos++] = 0x01; // Client Hello
        // Handshake length (3 bytes, big-endian)
        data[pos++] = (byte) ((bodyLen >> 16) & 0xFF);
        data[pos++] = (byte) ((bodyLen >> 8) & 0xFF);
        data[pos++] = (byte) (bodyLen & 0xFF);

        // Client version
        data[pos++] = 0x03;
        data[pos++] = 0x03; // TLS 1.2

        // Random (32 bytes of zeros)
        pos += 32;

        // Session ID length = 0
        data[pos++] = 0x00;

        // Cipher suites length = 2 (one suite)
        writeUint16BE(data, pos, 2);
        pos += 2;
        writeUint16BE(data, pos, 0x002F); // TLS_RSA_WITH_AES_128_CBC_SHA
        pos += 2;

        // Compression methods length = 1
        data[pos++] = 0x01;
        data[pos++] = 0x00; // null compression

        // Extensions length
        writeUint16BE(data, pos, extensionsLen);
        pos += 2;

        // SNI Extension
        writeUint16BE(data, pos, 0x0000); // extension type: SNI
        pos += 2;
        writeUint16BE(data, pos, sniExtLen); // extension data length
        pos += 2;
        writeUint16BE(data, pos, sniExtLen - 2); // SNI list length
        pos += 2;
        data[pos++] = 0x00; // host type: hostname
        writeUint16BE(data, pos, sniBytes.length);
        pos += 2;
        System.arraycopy(sniBytes, 0, data, pos, sniBytes.length);

        return data;
    }

    /**
     * Build a minimal DNS query for the given domain.
     */
    private static byte[] buildDNSQuery(String domain) {
        String[] labels = domain.split("\\.");

        // Calculate query section length
        int qnameLen = 0;
        for (String label : labels) {
            qnameLen += 1 + label.length(); // length byte + label
        }
        qnameLen += 1; // null terminator

        // 12 bytes header + qname + 4 bytes (QTYPE + QCLASS)
        int totalLen = 12 + qnameLen + 4;
        byte[] data = new byte[totalLen];

        // DNS Header
        data[0] = 0x00;
        data[1] = 0x01; // ID
        data[2] = 0x01; // QR=0 (query), Opcode=0, AA=0, TC=0, RD=1
        data[3] = 0x00; // RA=0, Z=0, RCODE=0
        data[4] = 0x00;
        data[5] = 0x01; // QDCOUNT = 1
        // ANCOUNT, NSCOUNT, ARCOUNT = 0

        // Question
        int pos = 12;
        for (String label : labels) {
            data[pos++] = (byte) label.length();
            for (char c : label.toCharArray()) {
                data[pos++] = (byte) c;
            }
        }
        data[pos++] = 0x00; // null terminator

        // QTYPE = A (1)
        data[pos++] = 0x00;
        data[pos++] = 0x01;
        // QCLASS = IN (1)
        data[pos++] = 0x00;
        data[pos] = 0x01;

        return data;
    }

    private static void writeUint16BE(byte[] data, int offset, int value) {
        data[offset] = (byte) ((value >> 8) & 0xFF);
        data[offset + 1] = (byte) (value & 0xFF);
    }
}
