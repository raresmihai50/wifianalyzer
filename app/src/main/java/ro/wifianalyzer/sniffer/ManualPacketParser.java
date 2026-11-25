package ro.wifianalyzer.sniffer;

import ro.wifianalyzer.model.EthernetHeader;
import ro.wifianalyzer.model.Ipv4Header;
import ro.wifianalyzer.model.ParsedPacket;
import ro.wifianalyzer.model.TcpHeader;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

public class ManualPacketParser {

    public static final int ETHERNET_HEADER_LEN = 14;

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    public EthernetHeader parseEthernet(byte[] raw) {
        if (raw == null || raw.length < ETHERNET_HEADER_LEN) {
            return null;
        }
        String dstMac = formatMac(raw, 0);
        String srcMac = formatMac(raw, 6);

        // combinam cei 2 octeti big-endian in uint16
        int etherType = ((raw[12] & 0xFF) << 8) | (raw[13] & 0xFF);
        return new EthernetHeader(dstMac, srcMac, etherType);
    }

    public Ipv4Header parseIpv4(byte[] raw, int offset) {
        if (raw == null || raw.length < offset + 20) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw);

        int verIhl = buf.get(offset) & 0xFF;
        int version = (verIhl >> 4) & 0x0F;
        int ihl = verIhl & 0x0F;

        if (version != 4 || ihl < 5 || raw.length < offset + ihl * 4) {
            return null;
        }

        int tos = buf.get(offset + 1) & 0xFF;
        int totalLength = buf.getShort(offset + 2) & 0xFFFF;
        int identification = buf.getShort(offset + 4) & 0xFFFF;

        int flagsAndFrag = buf.getShort(offset + 6) & 0xFFFF;
        int flags = (flagsAndFrag >> 13) & 0x07;
        int fragmentOffset = flagsAndFrag & 0x1FFF;

        int ttl = buf.get(offset + 8) & 0xFF;
        int protocol = buf.get(offset + 9) & 0xFF;
        int checksum = buf.getShort(offset + 10) & 0xFFFF;

        String srcIp = formatIpv4(raw, offset + 12);
        String dstIp = formatIpv4(raw, offset + 16);

        return new Ipv4Header(
                version, ihl, tos, totalLength, identification,
                flags, fragmentOffset, ttl, protocol, checksum, srcIp, dstIp
        );
    }

    public TcpHeader parseTcp(byte[] raw, int offset) {
        if (raw == null || raw.length < offset + 20) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(raw);

        int srcPort = buf.getShort(offset) & 0xFFFF;
        int dstPort = buf.getShort(offset + 2) & 0xFFFF;

        // mascam cu 0xffffffffl ca sa evitam numere negative pentru uint32
        long seqNum = buf.getInt(offset + 4) & 0xFFFFFFFFL;
        long ackNum = buf.getInt(offset + 8) & 0xFFFFFFFFL;

        int byte12 = buf.get(offset + 12) & 0xFF;
        int dataOffset = (byte12 >> 4) & 0x0F;
        int reserved = byte12 & 0x0F;

        if (dataOffset < 5 || raw.length < offset + dataOffset * 4) {
            return null;
        }

        int flags = buf.get(offset + 13) & 0xFF;
        int windowSize = buf.getShort(offset + 14) & 0xFFFF;
        int checksum = buf.getShort(offset + 16) & 0xFFFF;
        int urgentPointer = buf.getShort(offset + 18) & 0xFFFF;

        return new TcpHeader(
                srcPort, dstPort, seqNum, ackNum,
                dataOffset, reserved, flags, windowSize, checksum, urgentPointer
        );
    }

    public String extractHttpPayload(byte[] raw, Ipv4Header ipv4, TcpHeader tcp, int tcpOffset) {
        if (ipv4 == null || tcp == null) {
            return null;
        }
        if (tcp.srcPort() != 80 && tcp.dstPort() != 80) {
            return null;
        }

        int payloadOffset = tcpOffset + tcp.headerLengthBytes();
        int ipPacketEnd = Math.min(raw.length, ETHERNET_HEADER_LEN + ipv4.totalLength());
        int payloadLen = ipPacketEnd - payloadOffset;

        if (payloadLen <= 0) {
            return null;
        }
        return new String(raw, payloadOffset, payloadLen, StandardCharsets.US_ASCII);
    }

    public ParsedPacket parsePacket(long number, byte[] raw) {
        EthernetHeader eth = parseEthernet(raw);
        Ipv4Header ipv4 = null;
        TcpHeader tcp = null;
        String httpPayload = null;

        if (eth != null && eth.etherType() == 0x0800) {
            ipv4 = parseIpv4(raw, ETHERNET_HEADER_LEN);
            if (ipv4 != null && ipv4.protocol() == 6) {
                int tcpOffset = ETHERNET_HEADER_LEN + ipv4.headerLengthBytes();
                tcp = parseTcp(raw, tcpOffset);
                httpPayload = extractHttpPayload(raw, ipv4, tcp, tcpOffset);
            }
        }

        return new ParsedPacket(
                number,
                LocalTime.now().format(TIME_FMT),
                raw.length,
                raw,
                eth,
                ipv4,
                tcp,
                httpPayload
        );
    }

    private String formatMac(byte[] raw, int offset) {
        return String.format("%02X:%02X:%02X:%02X:%02X:%02X",
                raw[offset] & 0xFF, raw[offset + 1] & 0xFF, raw[offset + 2] & 0xFF,
                raw[offset + 3] & 0xFF, raw[offset + 4] & 0xFF, raw[offset + 5] & 0xFF);
    }

    private String formatIpv4(byte[] raw, int offset) {
        return (raw[offset] & 0xFF) + "."
                + (raw[offset + 1] & 0xFF) + "."
                + (raw[offset + 2] & 0xFF) + "."
                + (raw[offset + 3] & 0xFF);
    }
}
