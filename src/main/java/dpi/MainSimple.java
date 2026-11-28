package dpi;

import java.util.Arrays;
import java.util.Optional;

/**
 * Simple single-threaded test version — reads packets and extracts SNI.
 * 
 * Port of main_simple.cpp
 */
public class MainSimple {

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: java dpi.MainSimple <pcap_file>");
            return;
        }

        PcapReader reader = new PcapReader();
        try {
            if (!reader.open(args[0]))
                return;
        } catch (java.io.IOException e) {
            System.err.println("Cannot open input file: " + e.getMessage());
            return;
        }

        int count = 0;
        int tlsCount = 0;

        System.out.println("Processing packets...");

        PcapReader.RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            count++;
            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data);
            if (parsed == null)
                continue;
            if (!parsed.hasIp)
                continue;

            System.out.printf("Packet %d: %s:%d -> %s:%d",
                    count, parsed.srcIp, parsed.srcPort, parsed.destIp, parsed.destPort);

            // Try SNI extraction for HTTPS packets
            if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                // Calculate payload offset
                int payloadOffset = 14; // Ethernet
                int ipIhl = raw.data[14] & 0x0F;
                payloadOffset += ipIhl * 4;
                int tcpDataOffset = (raw.data[payloadOffset + 12] >> 4) & 0x0F;
                payloadOffset += tcpDataOffset * 4;

                if (payloadOffset < raw.data.length) {
                    int payloadLen = raw.data.length - payloadOffset;
                    byte[] payload = Arrays.copyOfRange(raw.data, payloadOffset, payloadOffset + payloadLen);
                    Optional<String> sni = SNIExtractor.extractSNI(payload);
                    if (sni.isPresent()) {
                        System.out.print(" [SNI: " + sni.get() + "]");
                        tlsCount++;
                    }
                }
            }

            System.out.println();
        }

        System.out.printf("%nTotal packets: %d%n", count);
        System.out.printf("SNI extracted: %d%n", tlsCount);

        reader.close();
    }
}
