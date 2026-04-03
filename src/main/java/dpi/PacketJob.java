package dpi;

/**
 * Represents a packet job passed between threads.
 * 
 * Port of the PacketJob struct from types.h
 * 
 * Contains the raw packet data plus parsed metadata for
 * efficient routing through the LB → FP pipeline.
 */
public class PacketJob {
    // --- Identity ---
    public int packetId;
    public long tsSec; // Timestamp seconds
    public long tsUsec; // Timestamp microseconds

    // --- Five-tuple for routing ---
    public FiveTuple tuple;

    // --- TCP flags (if TCP) ---
    public int tcpFlags;

    // --- Raw packet data ---
    public byte[] data;

    // --- Parsing offsets ---
    public int ethOffset = 0;
    public int ipOffset = 14; // Ethernet = 14 bytes
    public int transportOffset = 0;
    public int payloadOffset = 0;
    public int payloadLength = 0;

    public PacketJob() {
    }
}
