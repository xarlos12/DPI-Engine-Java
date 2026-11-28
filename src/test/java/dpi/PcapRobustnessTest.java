package dpi;

import org.junit.jupiter.api.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Robustness tests for PcapReader:
 * truncated, random bytes, zero-length, huge length, pcapng.
 * None may crash or hang; each must return a clear error.
 */
class PcapRobustnessTest {

    @Test
    void emptyFile_throwsClearException() {
        byte[] data = new byte[0];
        IOException ex = assertThrows(IOException.class, () -> openBytes(data));
        assertTrue(ex.getMessage().toLowerCase().contains("truncated") ||
                   ex.getMessage().toLowerCase().contains("24"),
                "Expected truncated/size message, got: " + ex.getMessage());
    }

    @Test
    void randomBytes_throwsClearException() {
        byte[] data = new byte[64];
        new java.util.Random(42).nextBytes(data);
        // Overwrite first 4 bytes with something that is not a valid magic
        data[0] = 0x00; data[1] = 0x01; data[2] = 0x02; data[3] = 0x03;
        IOException ex = assertThrows(IOException.class, () -> openBytes(data));
        assertTrue(ex.getMessage().toLowerCase().contains("magic") ||
                   ex.getMessage().toLowerCase().contains("invalid") ||
                   ex.getMessage().toLowerCase().contains("not a valid"),
                "Expected magic/invalid message, got: " + ex.getMessage());
    }

    @Test
    void pcapng_throwsClearException() {
        // pcapng SHB magic
        byte[] data = new byte[64];
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(0, 0x0a0d0d0a);
        IOException ex = assertThrows(IOException.class, () -> openBytes(data));
        assertTrue(ex.getMessage().toLowerCase().contains("pcapng"),
                "Expected pcapng message, got: " + ex.getMessage());
    }

    @Test
    void truncatedAfterGlobalHeader_returnsNullPacket() throws IOException {
        // Valid global header but no packets
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        PcapReader.writeGlobalHeader(out, 65535, 1);
        // No packets
        PcapReader reader = openBytes(baos.toByteArray());
        PcapReader.RawPacket pkt = reader.readNextPacket();
        assertNull(pkt, "Should return null at EOF, not throw");
    }

    @Test
    void hugeInclLen_returnsNull() throws IOException {
        // Valid header, then a packet header with inclLen = 0xFFFFFFF (> 65535)
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        PcapReader.writeGlobalHeader(out, 65535, 1);
        // Write a fake packet header
        ByteBuffer pktHdr = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        pktHdr.putInt(1_700_000_000); // ts_sec
        pktHdr.putInt(0);             // ts_usec
        pktHdr.putInt(0x0FFFFFF0);    // inclLen — way too large
        pktHdr.putInt(0x0FFFFFF0);    // origLen
        out.write(pktHdr.array());
        // No actual data

        PcapReader reader = openBytes(baos.toByteArray());
        // Should return null, not throw or hang
        PcapReader.RawPacket pkt = reader.readNextPacket();
        assertNull(pkt, "Huge inclLen should cause reader to return null");
    }

    @Test
    void validPcap_reads() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(baos);
        PcapReader.writeGlobalHeader(out, 65535, 1);
        byte[] pktData = new byte[]{0,1,2,3,4,5,6,7,8,9};
        PcapReader.writePacket(out, 1_700_000_000, 0, pktData);

        PcapReader reader = openBytes(baos.toByteArray());
        PcapReader.RawPacket pkt = reader.readNextPacket();
        assertNotNull(pkt);
        assertArrayEquals(pktData, pkt.data);
    }

    // ---- Helper ----

    private PcapReader openBytes(byte[] data) throws IOException {
        File tmp = File.createTempFile("pcap-test-", ".pcap");
        try {
            try (FileOutputStream fos = new FileOutputStream(tmp)) { fos.write(data); }
            PcapReader r = new PcapReader();
            r.open(tmp.getAbsolutePath()); // throws IOException on invalid
            return r;
        } finally {
            tmp.delete();
        }
    }
}
