package dpi;

import java.util.Optional;

/**
 * Basic packet dumper — prints packet headers without DPI.
 * 
 * Port of main.cpp
 */
public class PacketDumper {

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: java dpi.PacketDumper <pcap_file>");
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
        PcapReader.RawPacket raw;

        while ((raw = reader.readNextPacket()) != null) {
            count++;
            PacketParser.ParsedPacket parsed = PacketParser.parse(raw.data);
            if (parsed == null)
                continue;

            if (!parsed.hasIp) {
                System.out.printf("Packet %d: Non-IP (EtherType: 0x%04X)%n", count, parsed.etherType);
                continue;
            }

            System.out.printf("Packet %d: %s:%d -> %s:%d [%s]",
                    count, parsed.srcIp, parsed.srcPort, parsed.destIp, parsed.destPort,
                    parsed.hasTcp ? "TCP" : parsed.hasUdp ? "UDP" : "OTHER");

            if (parsed.hasTcp) {
                StringBuilder flags = new StringBuilder(" flags=[");
                if ((parsed.tcpFlags & 0x02) != 0)
                    flags.append("SYN ");
                if ((parsed.tcpFlags & 0x10) != 0)
                    flags.append("ACK ");
                if ((parsed.tcpFlags & 0x01) != 0)
                    flags.append("FIN ");
                if ((parsed.tcpFlags & 0x04) != 0)
                    flags.append("RST ");
                if ((parsed.tcpFlags & 0x08) != 0)
                    flags.append("PSH ");
                flags.append("]");
                System.out.print(flags);
            }

            System.out.printf(" len=%d%n", raw.data.length);
        }

        System.out.printf("%nTotal packets: %d%n", count);
        reader.close();
    }
}
