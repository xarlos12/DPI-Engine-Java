package dpi;

import java.util.Optional;

/**
 * Extracts domain/host information from packet payloads.
 * Supports:
 * - TLS Client Hello SNI extraction (HTTPS traffic)
 * - HTTP Host header extraction (plain HTTP)
 * - DNS query domain extraction
 *
 * Port of sni_extractor.h/.cpp from C++.
 */
public class SNIExtractor {

    // TLS Constants
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    // ==================== TLS SNI Extraction ====================

    /**
     * Check if the payload looks like a TLS Client Hello.
     */
    public static boolean isTLSClientHello(byte[] data, int offset, int length) {
        if (length < 9)
            return false;

        // Content Type = 0x16 (Handshake)
        if ((data[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE)
            return false;

        // TLS Version (bytes 1-2): accept 0x0300 through 0x0304
        int version = readUint16BE(data, offset + 1);
        if (version < 0x0300 || version > 0x0304)
            return false;

        // Record length
        int recordLength = readUint16BE(data, offset + 3);
        if (recordLength > length - 5)
            return false;

        // Handshake Type = 0x01 (Client Hello)
        if ((data[offset + 5] & 0xFF) != HANDSHAKE_CLIENT_HELLO)
            return false;

        return true;
    }

    /**
     * Extract SNI from a TLS Client Hello packet.
     *
     * @param data   the packet data array
     * @param offset start of TCP payload (after TCP header)
     * @param length length of the payload
     * @return the SNI hostname, or empty if not found
     */
    public static Optional<String> extractSNI(byte[] data, int offset, int length) {
        if (!isTLSClientHello(data, offset, length)) {
            return Optional.empty();
        }

        int end = offset + length;
        int pos = offset + 5; // Skip TLS record header (5 bytes)

        // Skip handshake header: type (1) + length (3)
        // We already confirmed byte at pos is 0x01 (Client Hello)
        pos += 4;

        // Client version (2 bytes)
        pos += 2;

        // Random (32 bytes)
        pos += 32;

        // Session ID
        if (pos >= end)
            return Optional.empty();
        int sessionIdLen = data[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > end)
            return Optional.empty();
        int cipherSuitesLen = readUint16BE(data, pos);
        pos += 2 + cipherSuitesLen;

        // Compression methods
        if (pos >= end)
            return Optional.empty();
        int compMethodsLen = data[pos] & 0xFF;
        pos += 1 + compMethodsLen;

        // Extensions length
        if (pos + 2 > end)
            return Optional.empty();
        int extensionsLen = readUint16BE(data, pos);
        pos += 2;

        int extensionsEnd = pos + extensionsLen;
        if (extensionsEnd > end) {
            extensionsEnd = end; // Truncated, but try to parse anyway
        }

        // Parse extensions to find SNI
        while (pos + 4 <= extensionsEnd) {
            int extType = readUint16BE(data, pos);
            int extLength = readUint16BE(data, pos + 2);
            pos += 4;

            if (pos + extLength > extensionsEnd)
                break;

            if (extType == EXTENSION_SNI) {
                // SNI extension found
                if (extLength < 5)
                    break;

                int sniListLength = readUint16BE(data, pos);
                if (sniListLength < 3)
                    break;

                int sniType = data[pos + 2] & 0xFF;
                int sniLength = readUint16BE(data, pos + 3);

                if (sniType != SNI_TYPE_HOSTNAME)
                    break;
                if (sniLength > extLength - 5)
                    break;

                // Extract the hostname
                return Optional.of(new String(data, pos + 5, sniLength));
            }

            pos += extLength;
        }

        return Optional.empty();
    }

    // ==================== HTTP Host Extraction ====================

    /**
     * Check if the payload looks like an HTTP request.
     */
    public static boolean isHTTPRequest(byte[] data, int offset, int length) {
        if (length < 4)
            return false;

        String[] methods = { "GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI" };
        String start = new String(data, offset, Math.min(4, length));

        for (String method : methods) {
            if (start.equals(method))
                return true;
        }
        return false;
    }

    /**
     * Extract Host header from an HTTP request.
     *
     * @param data   the packet data array
     * @param offset start of TCP payload
     * @param length length of the payload
     * @return the host value, or empty if not found
     */
    public static Optional<String> extractHTTPHost(byte[] data, int offset, int length) {
        if (!isHTTPRequest(data, offset, length)) {
            return Optional.empty();
        }

        int end = offset + length;

        // Search for "Host:" header (case-insensitive)
        for (int i = offset; i + 6 < end; i++) {
            char c0 = (char) (data[i] & 0xFF);
            char c1 = (char) (data[i + 1] & 0xFF);
            char c2 = (char) (data[i + 2] & 0xFF);
            char c3 = (char) (data[i + 3] & 0xFF);
            char c4 = (char) (data[i + 4] & 0xFF);

            if ((c0 == 'H' || c0 == 'h') &&
                    (c1 == 'o' || c1 == 'O') &&
                    (c2 == 's' || c2 == 'S') &&
                    (c3 == 't' || c3 == 'T') &&
                    c4 == ':') {

                // Skip "Host:" and whitespace
                int start = i + 5;
                while (start < end && (data[start] == ' ' || data[start] == '\t')) {
                    start++;
                }

                // Find end of line
                int lineEnd = start;
                while (lineEnd < end && data[lineEnd] != '\r' && data[lineEnd] != '\n') {
                    lineEnd++;
                }

                if (lineEnd > start) {
                    String host = new String(data, start, lineEnd - start);
                    // Remove port if present
                    int colonPos = host.indexOf(':');
                    if (colonPos >= 0) {
                        host = host.substring(0, colonPos);
                    }
                    return Optional.of(host);
                }
            }
        }

        return Optional.empty();
    }

    // ==================== DNS Query Extraction ====================

    /**
     * Check if the payload looks like a DNS query.
     */
    public static boolean isDNSQuery(byte[] data, int offset, int length) {
        if (length < 12)
            return false;

        // QR bit (byte 2, bit 7) — should be 0 for query
        if ((data[offset + 2] & 0x80) != 0)
            return false;

        // QDCOUNT (bytes 4-5) — should be > 0
        int qdcount = readUint16BE(data, offset + 4);
        return qdcount > 0;
    }

    /**
     * Extract the queried domain from a DNS request.
     *
     * @param data   the packet data array
     * @param offset start of UDP payload (after UDP header)
     * @param length length of the payload
     * @return the domain name, or empty if not found
     */
    public static Optional<String> extractDNSQuery(byte[] data, int offset, int length) {
        if (!isDNSQuery(data, offset, length)) {
            return Optional.empty();
        }

        int end = offset + length;
        int pos = offset + 12; // DNS query starts after 12-byte header
        StringBuilder domain = new StringBuilder();

        while (pos < end) {
            int labelLen = data[pos] & 0xFF;

            if (labelLen == 0)
                break;
            if (labelLen > 63)
                break; // Compression pointer or invalid

            pos++;
            if (pos + labelLen > end)
                break;

            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(data, pos, labelLen));
            pos += labelLen;
        }

        return domain.length() > 0 ? Optional.of(domain.toString()) : Optional.empty();
    }

    // ==================== QUIC Detection ====================

    // QUIC long header form bit (set in first byte)
    private static final int QUIC_LONG_HEADER_FORM = 0x80;
    // QUIC fixed bit
    private static final int QUIC_FIXED_BIT = 0x40;
    // QUIC Initial packet type (long header, bits 4-5 = 00)
    private static final int QUIC_INITIAL_PACKET_TYPE = 0x00;

    /**
     * Check if the payload looks like a QUIC Initial packet.
     * QUIC Initial packets have a long header with specific flags.
     *
     * @param data    the packet data array
     * @param offset  start of UDP payload
     * @param length  length of the payload
     * @param dstPort destination port (should be 443 for QUIC)
     * @return true if the payload appears to be a QUIC Initial packet
     */
    public static boolean isQUICInitial(byte[] data, int offset, int length, int dstPort) {
        // QUIC typically runs on UDP port 443
        if (dstPort != 443)
            return false;
        if (length < 5)
            return false;

        int firstByte = data[offset] & 0xFF;

        // Must be a long header (bit 7 set) with fixed bit (bit 6 set)
        if ((firstByte & QUIC_LONG_HEADER_FORM) == 0)
            return false;
        if ((firstByte & QUIC_FIXED_BIT) == 0)
            return false;

        // Check version field (bytes 1-4) — version 1 = 0x00000001, version 2 =
        // 0x6b3343cf
        long version = readUint32BE(data, offset + 1);
        if (version == 0)
            return false; // Version negotiation, not Initial

        // Packet type bits (bits 4-5 of first byte, for QUIC v1) = 0b00 for Initial
        int packetType = (firstByte >> 4) & 0x03;
        return packetType == QUIC_INITIAL_PACKET_TYPE;
    }

    /**
     * Extract SNI from a QUIC Initial packet.
     *
     * QUIC Initial packets embed a TLS Client Hello in a Crypto frame.
     * This method searches for the TLS Client Hello pattern within the QUIC payload
     * and then uses the standard TLS SNI extraction logic.
     *
     * Note: This is a best-effort extraction that works for unencrypted Initial
     * payloads. In practice, QUIC Initial packets are protected with
     * Initial keys derivable from the connection ID, but for DPI purposes
     * we attempt to find the Client Hello pattern directly.
     *
     * @param data   the packet data array
     * @param offset start of UDP payload
     * @param length length of the payload
     * @return the SNI hostname, or empty if not found
     */
    public static Optional<String> extractQUICSNI(byte[] data, int offset, int length) {
        // Search for TLS Client Hello pattern within the QUIC payload
        // TLS Client Hello starts with: 0x16 (Handshake) 0x03 0x0X (version) ...
        int end = offset + length;
        for (int i = offset + 5; i + 9 < end; i++) {
            if ((data[i] & 0xFF) == CONTENT_TYPE_HANDSHAKE) {
                int version = readUint16BE(data, i + 1);
                if (version >= 0x0300 && version <= 0x0304) {
                    int remaining = end - i;
                    Optional<String> sni = extractSNI(data, i, remaining);
                    if (sni.isPresent()) {
                        return sni;
                    }
                }
            }
        }
        return Optional.empty();
    }

    // ==================== Convenience overloads ====================

    /** Extract SNI from payload (offset=0). */
    public static Optional<String> extractSNI(byte[] data) {
        return extractSNI(data, 0, data.length);
    }

    /** Extract HTTP Host from payload (offset=0). */
    public static Optional<String> extractHTTPHost(byte[] data) {
        return extractHTTPHost(data, 0, data.length);
    }

    /** Extract DNS query domain from payload (offset=0). */
    public static Optional<String> extractDNSQuery(byte[] data) {
        return extractDNSQuery(data, 0, data.length);
    }

    // ==================== Helpers ====================

    private static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static long readUint32BE(byte[] data, int offset) {
        return ((long) (data[offset] & 0xFF) << 24) |
                ((long) (data[offset + 1] & 0xFF) << 16) |
                ((long) (data[offset + 2] & 0xFF) << 8) |
                (data[offset + 3] & 0xFF);
    }
}
