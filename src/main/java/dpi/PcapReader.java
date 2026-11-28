package dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads and writes PCAP files (Wireshark capture format).
 *
 * Phase 0 fix:
 * - Detects pcapng (magic 0x0a0d0d0a) and throws clearly instead of hanging.
 * - Rejects invalid magic numbers with a clear exception.
 * - Clamps inclLen to 0..65535 (unsigned) rather than signed comparison.
 * - Removes System.out.println from open() — use exceptions instead.
 */
public class PcapReader {

    private static final int PCAP_MAGIC_LE      = 0xa1b2c3d4; // little-endian
    private static final int PCAP_MAGIC_BE      = 0xd4c3b2a1; // big-endian (byte-swapped)
    private static final int PCAPNG_MAGIC       = 0x0a0d0d0a; // pcapng SHB
    private static final long MAX_INCL_LEN      = 65535L;

    private int snaplen;
    private int network;
    private boolean needsByteSwap = false;

    private DataInputStream input;

    public static class RawPacket {
        public int    tsSec;
        public int    tsUsec;
        public int    inclLen;
        public int    origLen;
        public byte[] data;
    }

    /**
     * Open a PCAP file for reading.
     * @throws IOException with a clear message on bad magic, pcapng, truncated header, etc.
     */
    public boolean open(String filename) throws IOException {
        input = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));

        byte[] headerBytes = new byte[24];
        try {
            input.readFully(headerBytes);
        } catch (EOFException e) {
            close();
            throw new IOException("Truncated PCAP file (less than 24 bytes)");
        }

        ByteBuffer buf = ByteBuffer.wrap(headerBytes);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        int magic = buf.getInt(0);

        // pcapng detection
        if (magic == PCAPNG_MAGIC) {
            close();
            throw new IOException("File is pcapng format, not classic pcap — only pcap is supported");
        }

        if (magic == PCAP_MAGIC_LE) {
            needsByteSwap = false;
            buf.order(ByteOrder.LITTLE_ENDIAN);
        } else if (magic == PCAP_MAGIC_BE) {
            needsByteSwap = true;
            buf.order(ByteOrder.BIG_ENDIAN);
        } else {
            // Also try big-endian native (rare)
            buf.order(ByteOrder.BIG_ENDIAN);
            int magicBE = buf.getInt(0);
            if (magicBE == PCAP_MAGIC_LE) {
                needsByteSwap = false;
            } else {
                close();
                throw new IOException(String.format(
                        "Invalid PCAP magic number: 0x%08x — not a valid pcap file", magic));
            }
        }

        buf.position(0);
        buf.getInt(); // magic (already read)
        buf.getShort(); // version major
        buf.getShort(); // version minor
        buf.getInt();   // thiszone
        buf.getInt();   // sigfigs
        snaplen = buf.getInt();
        network = buf.getInt();

        return true;
    }

    public RawPacket readNextPacket() {
        if (input == null) return null;

        try {
            byte[] hdrBytes = new byte[16];
            input.readFully(hdrBytes);
            ByteBuffer buf = ByteBuffer.wrap(hdrBytes);
            buf.order(needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);

            RawPacket pkt = new RawPacket();
            pkt.tsSec  = buf.getInt();
            pkt.tsUsec = buf.getInt();
            pkt.inclLen = buf.getInt();
            pkt.origLen = buf.getInt();

            long inclLenU = Integer.toUnsignedLong(pkt.inclLen);
            if (inclLenU > MAX_INCL_LEN) {
                // Malformed packet header — stop reading
                return null;
            }

            pkt.data = new byte[(int) inclLenU];
            if (pkt.data.length > 0) input.readFully(pkt.data);
            return pkt;

        } catch (EOFException e) {
            return null;
        } catch (IOException e) {
            return null;
        }
    }

    public void close() {
        if (input != null) {
            try { input.close(); } catch (IOException ignored) {}
            input = null;
        }
    }

    public int getSnaplen() { return snaplen; }
    public int getNetwork() { return network; }
    public boolean isNeedsByteSwap() { return needsByteSwap; }

    // ========== Static helpers for writing PCAP output ==========

    public static void writeGlobalHeader(DataOutputStream out, int snaplen, int network) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(24);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(PCAP_MAGIC_LE);
        buf.putShort((short) 2);
        buf.putShort((short) 4);
        buf.putInt(0);
        buf.putInt(0);
        buf.putInt(snaplen);
        buf.putInt(network);
        out.write(buf.array());
    }

    public void writeMatchingGlobalHeader(DataOutputStream out) throws IOException {
        writeGlobalHeader(out, snaplen, network);
    }

    public static void writePacket(DataOutputStream out, int tsSec, int tsUsec, byte[] data) throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(16);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(tsSec);
        buf.putInt(tsUsec);
        buf.putInt(data.length);
        buf.putInt(data.length);
        out.write(buf.array());
        out.write(data);
    }
}
