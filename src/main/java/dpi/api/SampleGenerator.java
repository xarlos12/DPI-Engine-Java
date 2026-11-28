package dpi.api;

import dpi.*;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/**
 * Generates synthetic PCAP sample files at startup.
 *
 * Each sample contains valid Ethernet/IPv4/TCP or UDP frames with
 * embedded TLS ClientHello SNI extensions (and DNS/HTTP packets)
 * so that the DPI engine can classify and optionally block them.
 *
 * Samples:
 *   school  — YouTube, TikTok, Instagram, Discord flows
 *   office  — Netflix, Spotify, Zoom, Microsoft flows
 *   home    — Mixed: Google, YouTube, Netflix, Amazon, GitHub, Telegram
 */
public class SampleGenerator {

    private static final Map<String, byte[]> SAMPLE_BYTES = new LinkedHashMap<>();
    private static final List<Map<String, String>> SAMPLE_LIST = new ArrayList<>();

    public static synchronized void generateAll() {
        if (!SAMPLE_BYTES.isEmpty()) return; // already generated

        addSample("school",
                "School Network Traffic",
                "Simulates a school network with social media and streaming traffic. " +
                "Use the School preset to see blocked counts.",
                buildSchoolPcap());

        addSample("office",
                "Office Network Traffic",
                "Simulates office traffic including video calls, cloud services and streaming. " +
                "Use the Office preset to block entertainment apps.",
                buildOfficePcap());

        addSample("home",
                "Mixed Home Traffic",
                "Mixed home browsing: Google, YouTube, Netflix, Amazon, GitHub, Telegram, Spotify.",
                buildHomePcap());
    }

    private static void addSample(String id, String name, String desc, byte[] data) {
        SAMPLE_BYTES.put(id, data);
        Map<String, String> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("name", name);
        m.put("description", desc);
        m.put("packets", String.valueOf(countPackets(data)));
        SAMPLE_LIST.add(m);
    }

    public static List<Map<String, String>> getSampleList() { return SAMPLE_LIST; }

    public static byte[] getSampleBytes(String id) { return SAMPLE_BYTES.get(id); }

    // ---- PCAP builders ----

    private static byte[] buildSchoolPcap() {
        PcapBuilder b = new PcapBuilder();
        // YouTube flow — TLS SNI
        b.addTlsFlow("10.0.0.2", "142.250.80.78",  60000, 443, "www.youtube.com", 20);
        b.addTlsFlow("10.0.0.3", "185.60.212.162", 60001, 443, "www.instagram.com", 15);
        b.addTlsFlow("10.0.0.4", "184.51.137.100", 60002, 443, "www.tiktok.com", 18);
        b.addTlsFlow("10.0.0.5", "162.159.138.232",60003, 443, "discord.com", 12);
        b.addTlsFlow("10.0.0.6", "142.250.80.46",  60004, 443, "ytimg.com", 10);
        b.addDnsFlow("10.0.0.2", "8.8.8.8", "www.youtube.com", 5);
        b.addDnsFlow("10.0.0.3", "8.8.8.8", "instagram.com", 3);
        b.addHttpFlow("10.0.0.7", "93.184.216.34",  60005, 80, "www.example.com", 8);
        return b.build();
    }

    private static byte[] buildOfficePcap() {
        PcapBuilder b = new PcapBuilder();
        b.addTlsFlow("192.168.1.10", "52.113.194.132", 50000, 443, "teams.microsoft.com", 25);
        b.addTlsFlow("192.168.1.11", "54.74.159.1",    50001, 443, "www.netflix.com", 20);
        b.addTlsFlow("192.168.1.12", "35.186.224.47",  50002, 443, "open.spotify.com", 15);
        b.addTlsFlow("192.168.1.13", "170.114.52.2",   50003, 443, "zoom.us", 18);
        b.addTlsFlow("192.168.1.14", "140.82.113.4",   50004, 443, "github.com", 10);
        b.addTlsFlow("192.168.1.15", "209.197.3.15",   50005, 443, "www.amazon.com", 8);
        b.addDnsFlow("192.168.1.10", "8.8.8.8", "teams.microsoft.com", 4);
        b.addDnsFlow("192.168.1.11", "8.8.8.8", "netflix.com", 3);
        return b.build();
    }

    private static byte[] buildHomePcap() {
        PcapBuilder b = new PcapBuilder();
        b.addTlsFlow("192.168.0.100", "142.250.80.46",  40000, 443, "www.google.com", 15);
        b.addTlsFlow("192.168.0.101", "142.250.80.78",  40001, 443, "www.youtube.com", 20);
        b.addTlsFlow("192.168.0.102", "54.74.159.1",    40002, 443, "www.netflix.com", 18);
        b.addTlsFlow("192.168.0.103", "209.197.3.15",   40003, 443, "www.amazon.com",  12);
        b.addTlsFlow("192.168.0.104", "140.82.113.4",   40004, 443, "github.com", 10);
        b.addTlsFlow("192.168.0.105", "149.154.167.50", 40005, 443, "telegram.org", 8);
        b.addTlsFlow("192.168.0.106", "35.186.224.47",  40006, 443, "scdn.co", 10);
        b.addTlsFlow("192.168.0.107", "185.60.212.162", 40007, 443, "www.facebook.com", 7);
        b.addHttpFlow("192.168.0.108","93.184.216.34",  40008, 80, "www.example.com", 5);
        b.addDnsFlow("192.168.0.100", "8.8.8.8", "www.google.com", 3);
        b.addDnsFlow("192.168.0.101", "8.8.8.8", "www.youtube.com", 3);
        return b.build();
    }

    // ---- Packet counting helper ----

    private static int countPackets(byte[] pcap) {
        if (pcap.length < 24) return 0;
        int count = 0;
        int pos = 24;
        while (pos + 16 <= pcap.length) {
            int inclLen = ByteBuffer.wrap(pcap, pos + 8, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
            pos += 16 + inclLen;
            count++;
        }
        return count;
    }

    // ---- PCAP builder helper ----

    static class PcapBuilder {
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final DataOutputStream out;
        private int ts = 1_700_000_000; // base timestamp
        private int tsUsec = 0;

        PcapBuilder() {
            out = new DataOutputStream(buf);
            try {
                PcapReader.writeGlobalHeader(out, 65535, 1);
            } catch (IOException e) { throw new RuntimeException(e); }
        }

        /** Add a multi-packet TLS flow with ClientHello SNI. */
        void addTlsFlow(String srcIp, String dstIp, int srcPort, int dstPort, String sni, int extraDataPkts) {
            // SYN
            writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x02, new byte[0]));
            // SYN-ACK
            writePacket(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0x12, new byte[0]));
            // ACK
            writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x10, new byte[0]));
            // TLS ClientHello with SNI
            byte[] ch = buildTlsClientHello(sni);
            writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x18, ch));
            // Data packets (so blocking numbers are meaningful)
            byte[] data = new byte[500];
            new Random(sni.hashCode()).nextBytes(data);
            for (int i = 0; i < extraDataPkts; i++) {
                writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x18, data));
                writePacket(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0x18, data));
            }
            ts++;
        }

        void addDnsFlow(String srcIp, String dstIp, String domain, int count) {
            byte[] query = buildDnsQuery(domain);
            for (int i = 0; i < count; i++) {
                writePacket(buildUdpPacket(srcIp, dstIp, 54321, 53, query));
                ts++;
            }
        }

        void addHttpFlow(String srcIp, String dstIp, int srcPort, int dstPort, String host, int extraPkts) {
            writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x02, new byte[0]));
            writePacket(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0x12, new byte[0]));
            byte[] req = ("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: keep-alive\r\n\r\n").getBytes();
            writePacket(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0x18, req));
            byte[] resp = new byte[400];
            for (int i = 0; i < extraPkts; i++) {
                writePacket(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0x18, resp));
            }
            ts++;
        }

        byte[] build() {
            try { out.flush(); } catch (IOException e) { throw new RuntimeException(e); }
            return buf.toByteArray();
        }

        private void writePacket(byte[] pkt) {
            try {
                PcapReader.writePacket(out, ts, tsUsec, pkt);
                tsUsec += 1000;
                if (tsUsec >= 1_000_000) { tsUsec = 0; ts++; }
            } catch (IOException e) { throw new RuntimeException(e); }
        }
    }

    // ---- Raw packet builders ----

    static byte[] buildEthernetHeader(byte[] payload, int etherType) {
        byte[] eth = new byte[14 + payload.length];
        // dst MAC: broadcast; src MAC: 00:11:22:33:44:55
        eth[6] = 0x00; eth[7] = 0x11; eth[8] = 0x22; eth[9] = 0x33; eth[10] = 0x44; eth[11] = 0x55;
        eth[12] = (byte)(etherType >> 8);
        eth[13] = (byte)(etherType & 0xFF);
        System.arraycopy(payload, 0, eth, 14, payload.length);
        return eth;
    }

    static byte[] buildIpHeader(byte[] srcIpBytes, byte[] dstIpBytes, int protocol, byte[] payload) {
        int totalLen = 20 + payload.length;
        byte[] ip = new byte[totalLen];
        ip[0] = 0x45; // version=4, IHL=5
        ip[1] = 0;    // DSCP/ECN
        ip[2] = (byte)(totalLen >> 8);
        ip[3] = (byte)(totalLen & 0xFF);
        ip[4] = 0; ip[5] = 1; // ID
        ip[6] = 0; ip[7] = 0; // flags/frag
        ip[8] = 64;            // TTL
        ip[9] = (byte) protocol;
        ip[10] = 0; ip[11] = 0; // checksum (0 for simplicity)
        System.arraycopy(srcIpBytes, 0, ip, 12, 4);
        System.arraycopy(dstIpBytes, 0, ip, 16, 4);
        System.arraycopy(payload, 0, ip, 20, payload.length);
        return ip;
    }

    static byte[] buildTcpPacket(String srcIp, String dstIp, int srcPort, int dstPort, int flags, byte[] payload) {
        int tcpLen = 20 + payload.length;
        byte[] tcp = new byte[tcpLen];
        tcp[0] = (byte)(srcPort >> 8); tcp[1] = (byte)(srcPort & 0xFF);
        tcp[2] = (byte)(dstPort >> 8); tcp[3] = (byte)(dstPort & 0xFF);
        tcp[4] = tcp[5] = tcp[6] = tcp[7] = 0; // seq
        tcp[8] = tcp[9] = tcp[10] = tcp[11] = 0; // ack
        tcp[12] = 0x50; // data offset = 5 (20 bytes)
        tcp[13] = (byte) flags;
        tcp[14] = (byte) 0xFF; tcp[15] = (byte) 0xFF; // window
        tcp[16] = tcp[17] = 0; // checksum
        System.arraycopy(payload, 0, tcp, 20, payload.length);

        byte[] srcIpBytes = ipToBytes(srcIp);
        byte[] dstIpBytes = ipToBytes(dstIp);
        byte[] ip  = buildIpHeader(srcIpBytes, dstIpBytes, 6, tcp);
        return buildEthernetHeader(ip, 0x0800);
    }

    static byte[] buildUdpPacket(String srcIp, String dstIp, int srcPort, int dstPort, byte[] payload) {
        int udpLen = 8 + payload.length;
        byte[] udp = new byte[udpLen];
        udp[0] = (byte)(srcPort >> 8); udp[1] = (byte)(srcPort & 0xFF);
        udp[2] = (byte)(dstPort >> 8); udp[3] = (byte)(dstPort & 0xFF);
        udp[4] = (byte)(udpLen >> 8);  udp[5] = (byte)(udpLen & 0xFF);
        udp[6] = udp[7] = 0; // checksum
        System.arraycopy(payload, 0, udp, 8, payload.length);

        byte[] ip = buildIpHeader(ipToBytes(srcIp), ipToBytes(dstIp), 17, udp);
        return buildEthernetHeader(ip, 0x0800);
    }

    /** Build a minimal TLS 1.2 ClientHello with SNI extension. */
    static byte[] buildTlsClientHello(String sni) {
        byte[] sniBytes = sni.getBytes();
        int sniLen = sniBytes.length;

        // SNI extension: type(2) + len(2) + list len(2) + type(1) + name len(2) + name
        int extDataLen = 2 + 1 + 2 + sniLen;
        int extLen = 4 + extDataLen; // type(2)+len(2)+data

        // ClientHello body
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(body);
        try {
            d.writeShort(0x0303);    // TLS 1.2
            // random (32 bytes)
            d.write(new byte[32]);
            d.writeByte(0);          // session ID length
            d.writeShort(2);         // cipher suites length
            d.writeShort(0xC02B);    // cipher suite
            d.writeByte(1);          // compression methods length
            d.writeByte(0);          // null compression
            // Extensions
            d.writeShort(extLen);
            // SNI extension
            d.writeShort(0x0000);    // type: SNI
            d.writeShort(extDataLen);
            d.writeShort(sniLen + 3);// SNI list length
            d.writeByte(0);          // name type: host_name
            d.writeShort(sniLen);
            d.write(sniBytes);
        } catch (IOException e) { throw new RuntimeException(e); }

        byte[] bodyBytes = body.toByteArray();

        // TLS record header + Handshake header
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        DataOutputStream r = new DataOutputStream(record);
        try {
            r.writeByte(0x16);       // content type: Handshake
            r.writeShort(0x0301);    // TLS 1.0 (record layer)
            int handshakeLen = 4 + bodyBytes.length;
            r.writeShort(handshakeLen);
            r.writeByte(0x01);       // HandshakeType: ClientHello
            r.writeByte(0);
            r.writeShort(bodyBytes.length);
            r.write(bodyBytes);
        } catch (IOException e) { throw new RuntimeException(e); }
        return record.toByteArray();
    }

    /** Build a minimal DNS query for a domain. */
    static byte[] buildDnsQuery(String domain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(out);
        try {
            d.writeShort(0x1234); // transaction ID
            d.writeShort(0x0100); // flags: standard query
            d.writeShort(1);      // questions
            d.writeShort(0);      // answers
            d.writeShort(0);      // authority
            d.writeShort(0);      // additional
            // QNAME
            for (String label : domain.split("\\.")) {
                d.writeByte(label.length());
                d.write(label.getBytes());
            }
            d.writeByte(0);       // end of QNAME
            d.writeShort(1);      // QTYPE: A
            d.writeShort(1);      // QCLASS: IN
        } catch (IOException e) { throw new RuntimeException(e); }
        return out.toByteArray();
    }

    static byte[] ipToBytes(String ip) {
        String[] parts = ip.split("\\.");
        return new byte[]{
            (byte) Integer.parseInt(parts[0]),
            (byte) Integer.parseInt(parts[1]),
            (byte) Integer.parseInt(parts[2]),
            (byte) Integer.parseInt(parts[3])
        };
    }
}
