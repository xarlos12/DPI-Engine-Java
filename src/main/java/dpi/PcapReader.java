package dpi;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads and writes PCAP files (Wireshark capture format).
 *
 * PCAP File Format:
 *   [Global Header (24 bytes)]
 *   [Packet Header (16 bytes)][Packet Data (variable)] ...
 *
 * The global header starts with a magic number that tells us the byte order.
 */
public class PcapReader {

    // PCAP magic numbers
    private static final int PCAP_MAGIC_NATIVE  = 0xa1b2c3d4;
    private static final int PCAP_MAGIC_SWAPPED = 0xd4c3b2a1;

    // Global header fields (stored after reading)
    private int magicNumber;
    private int versionMajor;
    private int versionMinor;
    private int thiszone;
    private int sigfigs;
    private int snaplen;
    private int network;
    private boolean needsByteSwap = false;

    private DataInputStream input;

    /**
     * Represents a raw packet read from a PCAP file.
     */
    public static class RawPacket {
        public int tsSec;       // timestamp seconds
        public int tsUsec;      // timestamp microseconds
        public int inclLen;     // bytes saved in file
        public int origLen;     // original packet size
        public byte[] data;     // the actual packet bytes
    }

    /**
     * Open a PCAP file for reading.
     * @return true if successful
     */
    public boolean open(String filename) {
        try {
            input = new DataInputStream(new BufferedInputStream(new FileInputStream(filename)));

            // Read global header (24 bytes)
            byte[] headerBytes = new byte[24];
            input.readFully(headerBytes);
            ByteBuffer buf = ByteBuffer.wrap(headerBytes);

            // First, read magic in native order to determine byte order
            buf.order(ByteOrder.LITTLE_ENDIAN);
            int magic = buf.getInt(0);

            if (magic == PCAP_MAGIC_NATIVE) {
                needsByteSwap = false;
                buf.order(ByteOrder.LITTLE_ENDIAN);
            } else if (magic == PCAP_MAGIC_SWAPPED) {
                needsByteSwap = true;
                buf.order(ByteOrder.BIG_ENDIAN);
            } else {
                // Try big-endian
                buf.order(ByteOrder.BIG_ENDIAN);
                magic = buf.getInt(0);
                if (magic == PCAP_MAGIC_NATIVE) {
                    needsByteSwap = false;
                    buf.order(ByteOrder.BIG_ENDIAN);
                } else {
                    System.err.println("Error: Invalid PCAP magic number: 0x" +
                                       Integer.toHexString(magic));
                    close();
                    return false;
                }
            }

            buf.position(0);
            magicNumber = buf.getInt();
            versionMajor = buf.getShort() & 0xFFFF;
            versionMinor = buf.getShort() & 0xFFFF;
            thiszone = buf.getInt();
            sigfigs = buf.getInt();
            snaplen = buf.getInt();
            network = buf.getInt();

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + versionMajor + "." + versionMinor);
            System.out.println("  Snaplen: " + snaplen + " bytes");
            System.out.println("  Link type: " + network + (network == 1 ? " (Ethernet)" : ""));

            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename + " - " + e.getMessage());
            return false;
        }
    }

    /**
     * Read the next packet from the PCAP file.
     * @return a RawPacket, or null if no more packets
     */
    public RawPacket readNextPacket() {
        if (input == null) return null;

        try {
            // Read packet header (16 bytes)
            byte[] hdrBytes = new byte[16];
            input.readFully(hdrBytes);
            ByteBuffer buf = ByteBuffer.wrap(hdrBytes);
            buf.order(needsByteSwap ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);

            RawPacket pkt = new RawPacket();
            pkt.tsSec = buf.getInt();
            pkt.tsUsec = buf.getInt();
            pkt.inclLen = buf.getInt();
            pkt.origLen = buf.getInt();

            // Sanity check
            int inclLen = pkt.inclLen;
            if (inclLen < 0 || inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + inclLen);
                return null;
            }

            // Read packet data
            pkt.data = new byte[inclLen];
            input.readFully(pkt.data);

            return pkt;
        } catch (EOFException e) {
            return null; // End of file
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Close the PCAP file.
     */
    public void close() {
        if (input != null) {
            try { input.close(); } catch (IOException ignored) {}
            input = null;
        }
    }

    // ========== Accessors ==========
    public int getSnaplen() { return snaplen; }
    public int getNetwork() { return network; }
    public boolean isNeedsByteSwap() { return needsByteSwap; }

    // ========== Static helpers for writing PCAP output ==========

    /**
     * Write a PCAP global header to an output stream.
     */
    public static void writeGlobalHeader(DataOutputStream out, int snaplen, int network)
            throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(24);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(PCAP_MAGIC_NATIVE);  // magic
        buf.putShort((short) 2);        // version major
        buf.putShort((short) 4);        // version minor
        buf.putInt(0);                  // thiszone
        buf.putInt(0);                  // sigfigs
        buf.putInt(snaplen);            // snaplen
        buf.putInt(network);            // network (1 = Ethernet)
        out.write(buf.array());
    }

    /**
     * Write the same global header that was read from the input file.
     */
    public void writeMatchingGlobalHeader(DataOutputStream out) throws IOException {
        writeGlobalHeader(out, snaplen, network);
    }

    /**
     * Write a single packet to a PCAP output stream.
     */
    public static void writePacket(DataOutputStream out, int tsSec, int tsUsec, byte[] data)
            throws IOException {
        ByteBuffer buf = ByteBuffer.allocate(16);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(tsSec);
        buf.putInt(tsUsec);
        buf.putInt(data.length);    // incl_len
        buf.putInt(data.length);    // orig_len
        out.write(buf.array());
        out.write(data);
    }
}
